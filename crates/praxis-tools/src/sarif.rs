//! Pure zero-I/O, zero-dependency SARIF 2.1.0 serializer (`--format sarif`).
//!
//! Maps Praxis verification violations (`check`), repository vetting blind spots (`vet`),
//! and localized mutation survivors (`observe --witness-mutate`) to valid SARIF 2.1.0 JSON
//! suitable for GitHub Code Scanning and offline PR line annotations.

use praxis_kernel::history::sha256_hex;
use praxis_kernel::ir::escape_str;
use praxis_kernel::praxis::{PraxisReport, RelationStatus};
use crate::vet::VetReport;
use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;
use std::collections::BTreeMap;

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

/// Minimal pure location record for a surviving mutant emitted by `observe --witness-mutate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifSurvivorLoc {
    pub op: String,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub original: String,
    pub mutated: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SarifRuleMeta {
    id: String,
    short_desc: String,
    default_level: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SarifResultEntry {
    rule_id: String,
    level: &'static str,
    message: String,
    uri: String,
    start_line: usize,
    start_column: usize,
    fingerprint: String,
}

fn normalize_uri(uri: &str) -> String {
    let trimmed = uri.trim().trim_start_matches("./");
    if trimmed.is_empty() {
        "praxis.px".to_string()
    } else {
        trimmed.replace('\\', "/")
    }
}

fn fingerprint(rule_id: &str, uri: &str, line: usize, msg: &str) -> String {
    sha256_hex(format!("{rule_id}|{uri}|{line}|{msg}").as_bytes())
}

fn render_sarif_document(
    rules: &BTreeMap<String, SarifRuleMeta>,
    results: &[SarifResultEntry],
) -> String {
    let mut rules_json = Vec::with_capacity(rules.len());
    for rule in rules.values() {
        rules_json.push(format!(
            "{{\"id\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"defaultConfiguration\":{{\"level\":\"{}\"}}}}",
            escape_str(&rule.id),
            escape_str(&rule.short_desc),
            rule.default_level,
        ));
    }

    let mut results_json = Vec::with_capacity(results.len());
    for res in results {
        let line = res.start_line.max(1);
        let col = res.start_column.max(1);
        results_json.push(format!(
            "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}],\"partialFingerprints\":{{\"primaryLocationLineHash\":\"{}\"}}}}",
            escape_str(&res.rule_id),
            res.level,
            escape_str(&res.message),
            escape_str(&res.uri),
            line,
            col,
            escape_str(&res.fingerprint),
        ));
    }

    format!(
        "{{\"$schema\":\"{}\",\"version\":\"{}\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"praxis\",\"version\":\"0.6.0\",\"informationUri\":\"https://github.com/XartLab/Praxis\",\"properties\":{{\"kernelBuildId\":\"{}\"}},\"rules\":[{}]}}}},\"results\":[{}]}}]}}",
        SARIF_SCHEMA_URI,
        SARIF_VERSION,
        PRAXIS_KERNEL_BUILD_ID,
        rules_json.join(","),
        results_json.join(","),
    )
}

fn ensure_rule(
    rules: &mut BTreeMap<String, SarifRuleMeta>,
    id: &str,
    short_desc: &str,
    default_level: &'static str,
) {
    rules
        .entry(id.to_string())
        .or_insert_with(|| SarifRuleMeta {
            id: id.to_string(),
            short_desc: short_desc.to_string(),
            default_level,
        });
}

/// Convert a `praxis check` report into valid SARIF 2.1.0 JSON.
pub fn check_report_to_sarif(px_uri: &str, report: &PraxisReport, strict_jargon: bool) -> String {
    let uri = normalize_uri(px_uri);
    let mut rules: BTreeMap<String, SarifRuleMeta> = BTreeMap::new();
    let mut results: Vec<SarifResultEntry> = Vec::new();

    for v in &report.hard_violations {
        ensure_rule(
            &mut rules,
            v.code,
            &format!("Praxis kernel invariant violation ({})", v.code),
            "error",
        );
        let msg = format!("[{}] ({}): {}", v.code, v.entity, v.message);
        let line = v.line.max(1);
        results.push(SarifResultEntry {
            rule_id: v.code.to_string(),
            level: "error",
            fingerprint: fingerprint(v.code, &uri, line, &msg),
            message: msg,
            uri: uri.clone(),
            start_line: line,
            start_column: 1,
        });
    }

    let jargon_level = if strict_jargon { "error" } else { "warning" };
    for j in &report.jargon_leaks {
        ensure_rule(
            &mut rules,
            "PRAXIS_JARGON_LEAK",
            "Engineering jargon or code identifier leaked into human-facing contract text",
            jargon_level,
        );
        let msg = format!(
            "jargon/code token '{}' leaked in '{}': {}",
            j.term, j.entity, j.excerpt
        );
        let line = j.line.max(1);
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_JARGON_LEAK".to_string(),
            level: jargon_level,
            fingerprint: fingerprint("PRAXIS_JARGON_LEAK", &uri, line, &msg),
            message: msg,
            uri: uri.clone(),
            start_line: line,
            start_column: 1,
        });
    }

    for r in &report.relations {
        let hole_label = match &r.status {
            RelationStatus::SorryOrHole { .. } => Some("sorry_or_hole"),
            RelationStatus::VagueUndecided { .. } => Some("vague_undecided"),
            _ => None,
        };
        if let Some(lbl) = hole_label {
            ensure_rule(
                &mut rules,
                "PRAXIS_OPEN_HOLE",
                "Relation remains explicitly unverified (sorry) or undecided (vague)",
                "warning",
            );
            let msg = format!(
                "relation '{}' ({}) is not yet held: {}",
                r.relation.id,
                r.relation.statement,
                lbl
            );
            let line = r.relation.line.max(1);
            results.push(SarifResultEntry {
                rule_id: "PRAXIS_OPEN_HOLE".to_string(),
                level: "warning",
                fingerprint: fingerprint("PRAXIS_OPEN_HOLE", &uri, line, &msg),
                message: msg,
                uri: uri.clone(),
                start_line: line,
                start_column: 1,
            });
        }
    }

    for a in &report.asks {
        if a.decided_by.is_none() {
            ensure_rule(
                &mut rules,
                "PRAXIS_OPEN_ASK",
                "Open human decision required before completion",
                "note",
            );
            let msg = format!("open ask '{}': {}", a.id, a.question);
            results.push(SarifResultEntry {
                rule_id: "PRAXIS_OPEN_ASK".to_string(),
                level: "note",
                fingerprint: fingerprint("PRAXIS_OPEN_ASK", &uri, 1, &msg),
                message: msg,
                uri: uri.clone(),
                start_line: 1,
                start_column: 1,
            });
        }
    }

    render_sarif_document(&rules, &results)
}

/// Convert a `praxis vet` report into valid SARIF 2.1.0 JSON.
pub fn vet_report_to_sarif(px_uri: &str, report: &VetReport) -> String {
    let px = normalize_uri(px_uri);
    let mut rules: BTreeMap<String, SarifRuleMeta> = BTreeMap::new();
    let mut results: Vec<SarifResultEntry> = Vec::new();

    for u in &report.uncovered_files {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_UNCOVERED",
            "Repository source file is not covered by any active subject.scope",
            "warning",
        );
        let target_uri = normalize_uri(&u.path);
        let msg = format!(
            "uncovered source file '{}' (git churn={} commits) is not guarded by any active subject.scope in '{}'",
            target_uri, u.churn, px
        );
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_UNCOVERED".to_string(),
            level: "warning",
            fingerprint: fingerprint("PRAXIS_VET_UNCOVERED", &target_uri, 1, &msg),
            message: msg,
            uri: target_uri,
            start_line: 1,
            start_column: 1,
        });
    }

    for sid in &report.empty_scope_subjects {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_EMPTY_SCOPE",
            "Active executable subject does not declare any source scope",
            "error",
        );
        let msg = format!("active subject '{sid}' has no source scope declared");
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_EMPTY_SCOPE".to_string(),
            level: "error",
            fingerprint: fingerprint("PRAXIS_VET_EMPTY_SCOPE", &px, 1, &msg),
            message: msg,
            uri: px.clone(),
            start_line: 1,
            start_column: 1,
        });
    }

    for sid in &report.orphan_subjects {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_ORPHAN_SUBJECT",
            "Declared subject is never referenced by any active claim",
            "warning",
        );
        let msg = format!("orphan subject '{sid}' is not referenced by any active claim");
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_ORPHAN_SUBJECT".to_string(),
            level: "warning",
            fingerprint: fingerprint("PRAXIS_VET_ORPHAN_SUBJECT", &px, 1, &msg),
            message: msg,
            uri: px.clone(),
            start_line: 1,
            start_column: 1,
        });
    }

    for dup in &report.duplicate_subjects {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_DUPLICATE_SCOPE",
            "Multiple active subjects share identical run command and scope",
            "note",
        );
        let msg = format!(
            "duplicate subjects [{}] share identical run and scope",
            dup.subject_ids.join(", ")
        );
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_DUPLICATE_SCOPE".to_string(),
            level: "note",
            fingerprint: fingerprint("PRAXIS_VET_DUPLICATE_SCOPE", &px, 1, &msg),
            message: msg,
            uri: px.clone(),
            start_line: 1,
            start_column: 1,
        });
    }

    for fv in &report.forbid_violations {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_FORBID_VIOLATION",
            "Local import violates a human-pinned architectural forbids boundary",
            "error",
        );
        let from_uri = normalize_uri(&fv.from_file);
        let to_uri = normalize_uri(&fv.to_file);
        let msg = format!(
            "architectural rule '{}' forbids '{}' -> '{}' ({})",
            fv.rule_id, from_uri, to_uri, fv.reason
        );
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_FORBID_VIOLATION".to_string(),
            level: "error",
            fingerprint: fingerprint("PRAXIS_VET_FORBID_VIOLATION", &from_uri, 1, &msg),
            message: msg,
            uri: from_uri,
            start_line: 1,
            start_column: 1,
        });
    }

    for ui in &report.unscoped_imports {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_UNSCOPED_IMPORT",
            "Covered source file transitively imports an unscoped local repository file",
            "error",
        );
        let target_uri = normalize_uri(&ui.path);
        let msg = format!(
            "unscoped local import '{}' (depth={}, churn={}) is reachable from [{}]",
            target_uri,
            ui.depth,
            ui.churn,
            ui.imported_by.join(", ")
        );
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_UNSCOPED_IMPORT".to_string(),
            level: "error",
            fingerprint: fingerprint("PRAXIS_VET_UNSCOPED_IMPORT", &target_uri, 1, &msg),
            message: msg,
            uri: target_uri,
            start_line: 1,
            start_column: 1,
        });
    }

    for cb in &report.cochange_blindspots {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_COCHANGE_BLINDSPOT",
            "Uncovered source file frequently co-changes in Git commits with covered files",
            "warning",
        );
        let target_uri = normalize_uri(&cb.path);
        let msg = format!(
            "uncovered file '{}' co-changed {} time(s) with covered files [{}] (churn={})",
            target_uri,
            cb.cochange_count,
            cb.cochanged_with.join(", "),
            cb.churn
        );
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_COCHANGE_BLINDSPOT".to_string(),
            level: "warning",
            fingerprint: fingerprint("PRAXIS_VET_COCHANGE_BLINDSPOT", &target_uri, 1, &msg),
            message: msg,
            uri: target_uri,
            start_line: 1,
            start_column: 1,
        });
    }

    for rid in &report.dormant_relations {
        ensure_rule(
            &mut rules,
            "PRAXIS_VET_DORMANT_RELATION",
            "Active relation has no live supporting observation record",
            "note",
        );
        let msg = format!("dormant relation '{rid}' has no live observation record");
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_VET_DORMANT_RELATION".to_string(),
            level: "note",
            fingerprint: fingerprint("PRAXIS_VET_DORMANT_RELATION", &px, 1, &msg),
            message: msg,
            uri: px.clone(),
            start_line: 1,
            start_column: 1,
        });
    }

    render_sarif_document(&rules, &results)
}

/// Convert localized surviving mutants from `observe --witness-mutate` into SARIF 2.1.0 JSON.
pub fn mutation_survivors_to_sarif(
    subject_id: &str,
    survivors: &[SarifSurvivorLoc],
) -> String {
    let mut rules: BTreeMap<String, SarifRuleMeta> = BTreeMap::new();
    let mut results: Vec<SarifResultEntry> = Vec::new();

    for s in survivors {
        ensure_rule(
            &mut rules,
            "PRAXIS_MUTATION_SURVIVOR",
            "Clean-compiling source mutant survived the subject test command",
            "warning",
        );
        let target_uri = normalize_uri(&s.file);
        let line = s.line.max(1);
        let col = s.col.max(1);
        let msg = format!(
            "subject '{}' surviving {} mutant at {}:{}:{}: '{}' -> '{}' was not killed by tests",
            subject_id, s.op, target_uri, line, col, s.original, s.mutated
        );
        results.push(SarifResultEntry {
            rule_id: "PRAXIS_MUTATION_SURVIVOR".to_string(),
            level: "warning",
            fingerprint: fingerprint("PRAXIS_MUTATION_SURVIVOR", &target_uri, line, &msg),
            message: msg,
            uri: target_uri,
            start_line: line,
            start_column: col,
        });
    }

    render_sarif_document(&rules, &results)
}
