//! Pure zero-I/O repository contract vetting engine (`praxis vet`, `I28`).
//!
//! Inspired by AEL's `vet` + Deletion Test discipline while remaining 100% pure Rust with
//! zero external dependencies (no Tree-sitter/KCL) and zero recursion:
//! - Surfaces high-churn source files not guarded by any active `subject.scope` (blind spots)
//! - Detects orphan/unused subjects, empty scopes, duplicate `(run, scope)` subjects, and
//!   dormant/unobserved relations.

use crate::history::ResolvedHistory;
use crate::ir::{escape_str, ClaimVerdict, Determinacy, Program};
use crate::obs::ObservationRecord;
use std::collections::{BTreeMap, BTreeSet};

/// One repository source file not covered by any active `subject.scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncoveredFile {
    pub path: String,
    pub churn: usize,
}

/// Multiple active subjects sharing the exact same `(run, scope_files)` signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateSubjectGroup {
    pub run: String,
    pub scope_files: Vec<String>,
    pub subject_ids: Vec<String>,
}

/// Deterministic repository contract vetting report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VetReport {
    pub total_source_files: usize,
    pub covered_source_files: usize,
    pub scope_coverage_pct: usize,
    pub uncovered_files: Vec<UncoveredFile>,
    pub orphan_subjects: Vec<String>,
    pub empty_scope_subjects: Vec<String>,
    pub duplicate_subjects: Vec<DuplicateSubjectGroup>,
    pub dormant_relations: Vec<String>,
}

impl VetReport {
    pub fn has_blindspots(&self) -> bool {
        !self.uncovered_files.is_empty() || !self.empty_scope_subjects.is_empty()
    }
}

/// Returns true if a normalized relative path is a code source file tracked by `praxis vet`.
pub fn is_vettable_source_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".rs")
        || lower.ends_with(".py")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".go")
        || lower.ends_with(".c")
        || lower.ends_with(".h")
        || lower.ends_with(".cc")
        || lower.ends_with(".cpp")
        || lower.ends_with(".java")
        || lower.ends_with(".sh")
}

/// Pure zero-I/O contract vetting over pre-collected repository source files, expanded subject
/// scopes, Git commit churn counts, and optional observation logs.
pub fn vet_program_pure(
    prog: &Program,
    hist: &ResolvedHistory,
    repo_source_files: &BTreeSet<String>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
    git_churn_counts: &BTreeMap<String, usize>,
    obs_log: Option<&[ObservationRecord]>,
) -> VetReport {
    let active_claims: Vec<_> = prog
        .claims
        .iter()
        .filter(|c| !hist.retracted_claims.contains_key(&c.id))
        .collect();

    // Subjects referenced by at least one active claim.
    let mut referenced_subjects: BTreeSet<&str> = BTreeSet::new();
    for c in &active_claims {
        if let Some(sid) = c.subject.as_deref() {
            referenced_subjects.insert(sid);
        }
    }

    // 1. Orphan subjects (declared in .px but never referenced by any active claim).
    let mut orphan_subjects: Vec<String> = prog
        .subjects
        .iter()
        .filter(|s| !referenced_subjects.contains(s.id.as_str()))
        .map(|s| s.id.clone())
        .collect();
    orphan_subjects.sort();

    // 2. Covered source file set (union of resolved scopes across active referenced subjects)
    //    + empty scope detection + duplicate `(run, scope_files)` subject grouping.
    let mut covered_set: BTreeSet<String> = BTreeSet::new();
    let mut empty_scope_subjects: Vec<String> = Vec::new();
    let mut by_sig: BTreeMap<(String, Vec<String>), Vec<String>> = BTreeMap::new();

    for s in &prog.subjects {
        let files = scope_files_by_subject.get(&s.id);
        if !s.scope.is_empty() && files.map(|f| f.is_empty()).unwrap_or(true) {
            empty_scope_subjects.push(s.id.clone());
        }
        if referenced_subjects.contains(s.id.as_str()) {
            if let Some(fset) = files {
                for f in fset {
                    covered_set.insert(f.clone());
                }
            }
        }
        let run_norm = s.run.as_deref().unwrap_or("").trim().to_string();
        if !run_norm.is_empty() {
            let scope_vec: Vec<String> = files
                .map(|fset| fset.iter().cloned().collect())
                .unwrap_or_default();
            by_sig
                .entry((run_norm, scope_vec))
                .or_default()
                .push(s.id.clone());
        }
    }
    empty_scope_subjects.sort();

    let mut duplicate_subjects: Vec<DuplicateSubjectGroup> = Vec::new();
    for ((run, scope_files), mut ids) in by_sig {
        if ids.len() > 1 {
            ids.sort();
            duplicate_subjects.push(DuplicateSubjectGroup {
                run,
                scope_files,
                subject_ids: ids,
            });
        }
    }

    // 3. Uncovered source blind spots ranked descending by Git churn, then ascending by path.
    let mut uncovered_files: Vec<UncoveredFile> = Vec::new();
    let mut covered_source_files = 0usize;
    for path in repo_source_files {
        if !covered_set.contains(path) {
            let churn = git_churn_counts.get(path).copied().unwrap_or(0);
            uncovered_files.push(UncoveredFile {
                path: path.clone(),
                churn,
            });
        } else {
            covered_source_files += 1;
        }
    }
    uncovered_files.sort_by(|a, b| b.churn.cmp(&a.churn).then_with(|| a.path.cmp(&b.path)));

    let total_source_files = repo_source_files.len();
    let scope_coverage_pct = if total_source_files == 0 {
        100
    } else {
        covered_source_files.saturating_mul(100) / total_source_files
    };

    // 4. Dormant / unobserved relations (Deletion Test candidates).
    let observed_subjects: BTreeSet<&str> = obs_log
        .map(|recs| recs.iter().map(|r| r.subject_id.as_str()).collect())
        .unwrap_or_default();

    let mut dormant_relations: Vec<String> = Vec::new();
    for rel in &prog.relations {
        let rel_claims: Vec<_> = active_claims
            .iter()
            .copied()
            .filter(|c| c.relation == rel.id)
            .collect();
        let is_explicit_gap = rel.determinacy == Determinacy::Vague
            || rel_claims
                .iter()
                .any(|c| matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole));
        if is_explicit_gap {
            continue;
        }
        let has_subject = rel_claims.iter().any(|c| c.subject.is_some());
        if !has_subject {
            dormant_relations.push(rel.id.clone());
            continue;
        }
        if obs_log.is_some() {
            let any_observed = rel_claims.iter().any(|c| {
                c.subject
                    .as_deref()
                    .map(|sid| observed_subjects.contains(sid))
                    .unwrap_or(false)
            });
            if !any_observed {
                dormant_relations.push(rel.id.clone());
            }
        }
    }
    dormant_relations.sort();

    VetReport {
        total_source_files,
        covered_source_files,
        scope_coverage_pct,
        uncovered_files,
        orphan_subjects,
        empty_scope_subjects,
        duplicate_subjects,
        dormant_relations,
    }
}

/// Human-readable summary of a `VetReport`.
pub fn vet_to_text(r: &VetReport, max_uncovered: usize) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "PRAXIS VET — scope coverage: {}/{} ({}%) | uncovered: {} | orphans: {} | empty_scopes: {} | duplicates: {} | dormant_relations: {}\n",
        r.covered_source_files,
        r.total_source_files,
        r.scope_coverage_pct,
        r.uncovered_files.len(),
        r.orphan_subjects.len(),
        r.empty_scope_subjects.len(),
        r.duplicate_subjects.len(),
        r.dormant_relations.len()
    ));
    if !r.uncovered_files.is_empty() {
        out.push_str("Uncovered source blind spots (ranked by Git churn):\n");
        let limit = if max_uncovered == 0 {
            r.uncovered_files.len()
        } else {
            max_uncovered.min(r.uncovered_files.len())
        };
        for uf in &r.uncovered_files[..limit] {
            out.push_str(&format!("  - {} (churn={})\n", uf.path, uf.churn));
        }
        if r.uncovered_files.len() > limit {
            out.push_str(&format!(
                "  ... and {} more uncovered file(s)\n",
                r.uncovered_files.len() - limit
            ));
        }
    }
    if !r.orphan_subjects.is_empty() {
        out.push_str(&format!(
            "Orphan subjects (0 active claims): {}\n",
            r.orphan_subjects.join(", ")
        ));
    }
    if !r.empty_scope_subjects.is_empty() {
        out.push_str(&format!(
            "Empty-scope subjects: {}\n",
            r.empty_scope_subjects.join(", ")
        ));
    }
    if !r.duplicate_subjects.is_empty() {
        out.push_str("Duplicate (run, scope) subjects:\n");
        for dg in &r.duplicate_subjects {
            out.push_str(&format!(
                "  - [{}] run=\"{}\" (scope_files={})\n",
                dg.subject_ids.join(", "),
                dg.run,
                dg.scope_files.len()
            ));
        }
    }
    if !r.dormant_relations.is_empty() {
        out.push_str(&format!(
            "Dormant / unobserved relations (Deletion-Test candidates): {}\n",
            r.dormant_relations.join(", ")
        ));
    }
    out.trim_end().to_string()
}

/// Deterministic zero-dependency JSON serialization of a `VetReport`.
pub fn vet_to_json(r: &VetReport) -> String {
    let unc: Vec<String> = r
        .uncovered_files
        .iter()
        .map(|u| {
            format!(
                "{{\"path\":\"{}\",\"churn\":{}}}",
                escape_str(&u.path),
                u.churn
            )
        })
        .collect();
    let orphans: Vec<String> = r
        .orphan_subjects
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    let empty: Vec<String> = r
        .empty_scope_subjects
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    let dups: Vec<String> = r
        .duplicate_subjects
        .iter()
        .map(|d| {
            let sids: Vec<String> = d
                .subject_ids
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            let sfiles: Vec<String> = d
                .scope_files
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            format!(
                "{{\"run\":\"{}\",\"scope_files\":[{}],\"subject_ids\":[{}]}}",
                escape_str(&d.run),
                sfiles.join(","),
                sids.join(",")
            )
        })
        .collect();
    let dorm: Vec<String> = r
        .dormant_relations
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    format!(
        "{{\"total_source_files\":{},\"covered_source_files\":{},\"scope_coverage_pct\":{},\"has_blindspots\":{},\"uncovered_files\":[{}],\"orphan_subjects\":[{}],\"empty_scope_subjects\":[{}],\"duplicate_subjects\":[{}],\"dormant_relations\":[{}]}}",
        r.total_source_files,
        r.covered_source_files,
        r.scope_coverage_pct,
        r.has_blindspots(),
        unc.join(","),
        orphans.join(","),
        empty.join(","),
        dups.join(","),
        dorm.join(",")
    )
}
