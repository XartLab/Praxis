//! Pure zero-I/O, zero-recursion modular specification linker (`import "<rel_path>"`).
//!
//! Enforces Fail-Closed guarantees across multi-file `.praxis/` contract graphs:
//! - Path confinement (`E_IMPORT_PATH_INVALID`): rejects absolute paths, Windows drive letters,
//!   NUL bytes, non-`.px` extensions, and `..` traversal above the workspace root.
//! - Completeness (`E_IMPORT_MISSING`): rejects any referenced module absent from the snapshot.
//! - Acyclicity (`E_IMPORT_CYCLE`): iterative 3-color DFS detects direct or transitive import cycles
//!   with O(1) call-stack depth (zero recursion).
//! - Uniqueness (`E_IMPORT_DUPLICATE_ID`): rejects cross-module collisions on any named entity ID
//!   (`tobe`, `tobe_change`, `relation`, `subject`, `situation`, `claim`, `broke`, `ask`, `decide`,
//!   `forbids`, `world`, `use`, `event`, or named `glossary`).

use crate::history::{resolve_history, ResolvedHistory};
use crate::ir::{ImportDecl, Program};
use crate::parser::parse_program;
use std::collections::{BTreeMap, BTreeSet};

/// Normalize a relative `.px` module path (used for entry paths and map keys).
pub fn normalize_module_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: empty or NUL module path '{raw}'"
        ));
    }
    if trimmed.starts_with('/') || is_windows_drive_path(&trimmed) {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: module path '{raw}' must be workspace-relative"
        ));
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segs.pop().is_none() {
                return Err(format!(
                    "E_IMPORT_PATH_INVALID: module path '{raw}' escapes project root"
                ));
            }
        } else {
            segs.push(seg);
        }
    }
    if segs.is_empty() {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: module path '{raw}' resolves to empty path"
        ));
    }
    let norm = segs.join("/");
    if !norm.ends_with(".px") {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: imported module '{raw}' must have a '.px' extension"
        ));
    }
    Ok(norm)
}

/// Resolve an `import "<raw_import>"` written inside `importer_rel` into a canonical relative key.
///
/// Rejects absolute paths, drive prefixes, NULs, non-`.px` targets, and any `..` that escapes
/// above the root directory.
pub fn normalize_import_path(importer_rel: &str, raw_import: &str) -> Result<String, String> {
    let imp = raw_import.trim().replace('\\', "/");
    if imp.is_empty() || imp.contains('\0') {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: empty or NUL import path in '{importer_rel}'"
        ));
    }
    if imp.starts_with('/') || is_windows_drive_path(&imp) {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: import '{raw_import}' in '{importer_rel}' must be relative (absolute paths forbidden)"
        ));
    }
    let importer_norm = importer_rel.trim().replace('\\', "/");
    let mut segs: Vec<String> = Vec::new();
    if let Some((parent, _)) = importer_norm.rsplit_once('/') {
        for seg in parent.split('/') {
            if !seg.is_empty() && seg != "." {
                segs.push(seg.to_string());
            }
        }
    }
    for seg in imp.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segs.pop().is_none() {
                return Err(format!(
                    "E_IMPORT_PATH_INVALID: import '{raw_import}' in '{importer_rel}' escapes project root"
                ));
            }
        } else {
            segs.push(seg.to_string());
        }
    }
    if segs.is_empty() {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: import '{raw_import}' in '{importer_rel}' resolves to empty path"
        ));
    }
    let norm = segs.join("/");
    if !norm.ends_with(".px") {
        return Err(format!(
            "E_IMPORT_PATH_INVALID: import '{raw_import}' in '{importer_rel}' must target a '.px' file"
        ));
    }
    Ok(norm)
}

fn is_windows_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn max_timeline_span(p: &Program) -> usize {
    let mut max_seq: Option<usize> = None;
    for t in &p.tobes {
        max_seq = Some(max_seq.map_or(t.timeline_seq, |m| m.max(t.timeline_seq)));
    }
    for tc in &p.tobe_changes {
        max_seq = Some(max_seq.map_or(tc.timeline_seq, |m| m.max(tc.timeline_seq)));
    }
    for ev in &p.events {
        max_seq = Some(max_seq.map_or(ev.timeline_seq, |m| m.max(ev.timeline_seq)));
    }
    for c in &p.claims {
        max_seq = Some(max_seq.map_or(c.timeline_seq, |m| m.max(c.timeline_seq)));
    }
    for b in &p.brokes {
        max_seq = Some(max_seq.map_or(b.timeline_seq, |m| m.max(b.timeline_seq)));
    }
    for a in &p.asks {
        max_seq = Some(max_seq.map_or(a.timeline_seq, |m| m.max(a.timeline_seq)));
    }
    for d in &p.decisions {
        max_seq = Some(max_seq.map_or(d.timeline_seq, |m| m.max(d.timeline_seq)));
    }
    match max_seq {
        Some(m) => m + 1,
        None => 0,
    }
}

fn register_unique_id(
    seen: &mut BTreeMap<String, String>,
    kind: &str,
    id: &str,
    module_path: &str,
) -> Result<(), String> {
    if let Some(prev_mod) = seen.get(id) {
        return Err(format!(
            "E_IMPORT_DUPLICATE_ID: duplicate {kind} id '{id}' declared in both '{prev_mod}' and '{module_path}'"
        ));
    }
    seen.insert(id.to_string(), module_path.to_string());
    Ok(())
}

/// Link an entry module and all transitively imported `.px` modules purely in memory.
///
/// Uses an explicit iterative 3-color DFS stack (zero recursion) to detect cycles and
/// produce a deterministic dependency-first topological order, then merges all entities
/// with Fail-Closed duplicate-ID checks and monotonic `timeline_seq` preservation.
///
/// Returns `(merged_program, resolved_history, linked_module_paths_in_topo_order)`.
pub fn load_linked_pure(
    entry_path: &str,
    sources: &BTreeMap<String, String>,
) -> Result<(Program, ResolvedHistory, Vec<String>), String> {
    let entry_key = normalize_module_key(entry_path)?;
    if !sources.contains_key(&entry_key) {
        return Err(format!(
            "E_IMPORT_MISSING: entry module '{entry_key}' not present in source snapshot"
        ));
    }

    let mut parsed: BTreeMap<String, Program> = BTreeMap::new();
    let mut normalized_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // 0 = unvisited, 1 = gray (on active stack), 2 = black (finished)
    let mut color: BTreeMap<String, u8> = BTreeMap::new();
    let mut post_order: Vec<String> = Vec::new();
    let mut active_chain: Vec<String> = Vec::new();

    // Parse entry first and push onto explicit iterative DFS stack: `(module_key, next_dep_index)`.
    let entry_src = sources.get(&entry_key).ok_or_else(|| {
        format!("E_IMPORT_MISSING: entry module '{entry_key}' missing from snapshot")
    })?;
    let entry_prog = parse_program(entry_src)
        .map_err(|e| format!("module '{entry_key}': {e}"))?;
    let mut entry_deps = Vec::with_capacity(entry_prog.imports.len());
    for imp in &entry_prog.imports {
        entry_deps.push(normalize_import_path(&entry_key, &imp.path)?);
    }
    parsed.insert(entry_key.clone(), entry_prog);
    normalized_deps.insert(entry_key.clone(), entry_deps);
    color.insert(entry_key.clone(), 1);
    active_chain.push(entry_key.clone());

    let mut stack: Vec<(String, usize)> = vec![(entry_key.clone(), 0)];

    while let Some((cur, idx)) = stack.last_mut() {
        let cur_key = cur.clone();
        let next_dep = normalized_deps
            .get(&cur_key)
            .and_then(|deps| deps.get(*idx))
            .cloned();

        match next_dep {
            Some(dep_key) => {
                *idx += 1;
                let dep_state = color.get(&dep_key).copied().unwrap_or(0);
                if dep_state == 1 {
                    let start_pos = active_chain
                        .iter()
                        .position(|m| m == &dep_key)
                        .unwrap_or(0);
                    let mut cycle: Vec<String> = active_chain[start_pos..].to_vec();
                    cycle.push(dep_key.clone());
                    return Err(format!(
                        "E_IMPORT_CYCLE: cyclic module import detected ({})",
                        cycle.join(" -> ")
                    ));
                }
                if dep_state == 2 {
                    continue;
                }
                let dep_src = sources.get(&dep_key).ok_or_else(|| {
                    format!(
                        "E_IMPORT_MISSING: imported module '{dep_key}' (referenced by '{cur_key}') not found"
                    )
                })?;
                let dep_prog = parse_program(dep_src)
                    .map_err(|e| format!("module '{dep_key}': {e}"))?;
                let mut sub_deps = Vec::with_capacity(dep_prog.imports.len());
                for imp in &dep_prog.imports {
                    sub_deps.push(normalize_import_path(&dep_key, &imp.path)?);
                }
                parsed.insert(dep_key.clone(), dep_prog);
                normalized_deps.insert(dep_key.clone(), sub_deps);
                color.insert(dep_key.clone(), 1);
                active_chain.push(dep_key.clone());
                stack.push((dep_key, 0));
            }
            None => {
                stack.pop();
                active_chain.pop();
                color.insert(cur_key.clone(), 2);
                post_order.push(cur_key);
            }
        }
    }

    // Fast path for single-module documents (no imports): preserve original AST verbatim.
    if post_order.len() == 1 {
        let mut prog = parsed.remove(&entry_key).unwrap_or_default();
        prog.imports.clear();
        let hist = resolve_history(&prog)?;
        return Ok((prog, hist, post_order));
    }

    // Deterministic dependency-first merge with Fail-Closed cross-module duplicate-ID rejection.
    let mut merged = Program::default();
    let mut seen_worlds: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_uses: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_events: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_tobes: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_tobe_changes: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_relations: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_subjects: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_situations: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_claims: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_brokes: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_asks: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_decisions: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_forbids: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_glossaries: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_changes: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_import_paths: BTreeSet<String> = BTreeSet::new();

    let mut timeline_offset: usize = 0;
    let mut event_seq: usize = 0;

    for mod_key in &post_order {
        let Some(p) = parsed.remove(mod_key) else {
            continue;
        };
        let span = max_timeline_span(&p);

        for cap in p.have {
            merged.have.insert(cap);
        }
        for (attr, cost) in p.probe_costs {
            merged.probe_costs.insert(attr, cost);
        }
        for w in p.worlds {
            register_unique_id(&mut seen_worlds, "world", &w.id, mod_key)?;
            merged.worlds.push(w);
        }
        for u in p.uses {
            register_unique_id(&mut seen_uses, "use", &u.name, mod_key)?;
            merged.uses.push(u);
        }
        for mut ev in p.events {
            register_unique_id(&mut seen_events, "event", &ev.id, mod_key)?;
            if let Some(prev_mod) = seen_claims.get(&ev.id) {
                return Err(format!(
                    "E_IMPORT_DUPLICATE_ID: event id '{}' in '{}' collides with claim id in '{}'",
                    ev.id, mod_key, prev_mod
                ));
            }
            ev.seq = event_seq;
            event_seq += 1;
            ev.timeline_seq += timeline_offset;
            merged.events.push(ev);
        }
        for mut t in p.tobes {
            register_unique_id(&mut seen_tobes, "tobe", &t.id, mod_key)?;
            t.timeline_seq += timeline_offset;
            merged.tobes.push(t);
        }
        for mut tc in p.tobe_changes {
            register_unique_id(&mut seen_tobe_changes, "tobe_change", &tc.id, mod_key)?;
            tc.timeline_seq += timeline_offset;
            merged.tobe_changes.push(tc);
        }
        for r in p.relations {
            register_unique_id(&mut seen_relations, "relation", &r.id, mod_key)?;
            merged.relations.push(r);
        }
        for a in p.allows {
            merged.allows.push(a);
        }
        for g in p.glossaries {
            if let Some(gid) = &g.id {
                register_unique_id(&mut seen_glossaries, "glossary", gid, mod_key)?;
            }
            merged.glossaries.push(g);
        }
        for s in p.subjects {
            register_unique_id(&mut seen_subjects, "subject", &s.id, mod_key)?;
            merged.subjects.push(s);
        }
        for sit in p.situations {
            register_unique_id(&mut seen_situations, "situation", &sit.id, mod_key)?;
            merged.situations.push(sit);
        }
        for mut c in p.claims {
            register_unique_id(&mut seen_claims, "claim", &c.id, mod_key)?;
            if let Some(prev_mod) = seen_events.get(&c.id) {
                return Err(format!(
                    "E_IMPORT_DUPLICATE_ID: claim id '{}' in '{}' collides with event id in '{}'",
                    c.id, mod_key, prev_mod
                ));
            }
            c.timeline_seq += timeline_offset;
            merged.claims.push(c);
        }
        for mut b in p.brokes {
            register_unique_id(&mut seen_brokes, "broke", &b.id, mod_key)?;
            b.timeline_seq += timeline_offset;
            merged.brokes.push(b);
        }
        for mut a in p.asks {
            register_unique_id(&mut seen_asks, "ask", &a.id, mod_key)?;
            a.timeline_seq += timeline_offset;
            merged.asks.push(a);
        }
        for mut d in p.decisions {
            register_unique_id(&mut seen_decisions, "decide", &d.id, mod_key)?;
            d.timeline_seq += timeline_offset;
            merged.decisions.push(d);
        }
        for f in p.forbids {
            register_unique_id(&mut seen_forbids, "forbids", &f.id, mod_key)?;
            merged.forbids.push(f);
        }
        for ch in p.changes {
            register_unique_id(&mut seen_changes, "change", &ch.id, mod_key)?;
            merged.changes.push(ch);
        }
        if let Some(deps) = normalized_deps.get(mod_key) {
            for dep in deps {
                if seen_import_paths.insert(dep.clone()) {
                    merged.imports.push(ImportDecl {
                        path: dep.clone(),
                        line: 1,
                    });
                }
            }
        }

        timeline_offset += span;
    }

    let hist = resolve_history(&merged)?;
    Ok((merged, hist, post_order))
}
