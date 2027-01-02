//! Pure zero-I/O SHA-256 read-only spec & artifact anti-tamper boundary.
//!
//! Computes deterministic SHA-256 fingerprints over every committed specification unit
//! using an immutable in-memory `ArtifactMap` (no filesystem I/O inside `praxis-kernel`).

use crate::history::sha256_hex;
use crate::ir::{Determinacy, Program};
use std::collections::BTreeMap;

/// Dedicated CLI exit code on unauthorized spec/pin/log tampering.
pub const EXIT_SPEC_TAMPER: u8 = 3;

/// Immutable in-memory map of bound artifact relative path -> raw file bytes.
pub type ArtifactMap = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinDrift {
    Modified {
        key: String,
        expected: String,
        actual: String,
    },
    Deleted {
        key: String,
        expected: String,
    },
}

/// Compute canonical SHA-256 pins for every protected specification unit in `prog` purely in memory.
pub fn compute_pins_pure(prog: &Program, artifacts: &ArtifactMap) -> BTreeMap<String, String> {
    let mut pins = BTreeMap::new();

    for t in &prog.tobes {
        let canon = format!("tobe|{}|{}|{}", t.id, t.text, t.by.as_deref().unwrap_or(""));
        pins.insert(format!("tobe:{}", t.id), sha256_hex(canon.as_bytes()));
    }
    for r in &prog.relations {
        // Keep canonical string byte-identical to v0.5 when `depends` is empty & `determinacy` is default.
        let mut canon = format!(
            "relation|{}|under={}|stmt={}|cancel={}|source={}|use={}",
            r.id,
            r.under,
            r.statement,
            r.cancel,
            r.source.as_deref().unwrap_or(""),
            r.use_name.as_deref().unwrap_or("")
        );
        if !r.depends.is_empty() {
            canon.push_str(&format!("|depends={}", r.depends.join(",")));
        }
        if r.determinacy != Determinacy::Determined {
            canon.push_str(&format!("|det={}", r.determinacy.as_str()));
        }
        if r.tier != crate::ir::ContractTier::Core {
            canon.push_str(&format!("|tier={}", r.tier.as_str()));
        }
        if r.status != crate::ir::ContractStatus::Active {
            canon.push_str(&format!("|status={}", r.status.as_str()));
        }
        if !r.rejected_alternatives.is_empty() {
            canon.push_str(&format!("|rejected={}", r.rejected_alternatives.join(";")));
        }
        pins.insert(format!("relation:{}", r.id), sha256_hex(canon.as_bytes()));
    }
    for s in &prog.subjects {
        let mut canon = format!(
            "subject|{}|kind={}|run={}|inst={}|art={}|g={}|r={}|u={}",
            s.id,
            s.kind.as_str(),
            s.run.as_deref().unwrap_or(""),
            s.instrument.as_deref().unwrap_or(""),
            s.artifact.as_deref().unwrap_or(""),
            s.green.as_deref().unwrap_or(""),
            s.red.as_deref().unwrap_or(""),
            s.unreadable.as_deref().unwrap_or("")
        );
        if !s.scope.is_empty() {
            canon.push_str(&format!("|scope={}", s.scope.join(",")));
        }
        if !s.anchors.is_empty() {
            canon.push_str(&format!("|anchors={}", s.anchors.join(",")));
        }
        if let Some(pf) = &s.probe_fail {
            canon.push_str(&format!("|probe_fail={pf}"));
        }
        if let Some(dev) = s.device {
            if dev != crate::ir::DeviceTarget::Any {
                canon.push_str(&format!("|device={}", dev.as_str()));
            }
        }
        if let Some(ae) = &s.max_abs_err {
            canon.push_str(&format!("|max_abs_err={ae}"));
        }
        if let Some(re) = &s.max_rel_err {
            canon.push_str(&format!("|max_rel_err={re}"));
        }
        if s.forbid_nan {
            canon.push_str("|forbid_nan=true");
        }
        if s.forbid_oom {
            canon.push_str("|forbid_oom=true");
        }
        if let Some(dr) = s.deterministic_runs {
            canon.push_str(&format!("|det_runs={dr}"));
        }
        pins.insert(format!("subject:{}", s.id), sha256_hex(canon.as_bytes()));
        if let Some(art) = &s.artifact {
            if let Some(bytes) = artifacts.get(art) {
                pins.insert(format!("artifact:{}:{art}", s.id), sha256_hex(bytes));
            }
        }
    }
    for sit in &prog.situations {
        let canon = format!(
            "situation|{}|desc={}|setup={}|fam={}|rev={}|exp={}",
            sit.id,
            sit.description,
            sit.setup.as_deref().unwrap_or(""),
            sit.family.as_deref().unwrap_or(""),
            sit.rev.as_deref().unwrap_or(""),
            sit.expected.map(|o| o.as_str()).unwrap_or("")
        );
        pins.insert(format!("situation:{}", sit.id), sha256_hex(canon.as_bytes()));
    }
    for w in &prog.worlds {
        let attrs: Vec<String> = w.attrs.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let canon = format!("world|{}|w={}|{}", w.id, w.weight, attrs.join(","));
        pins.insert(format!("world:{}", w.id), sha256_hex(canon.as_bytes()));
    }
    for u in &prog.uses {
        let probes = u
            .probes
            .as_ref()
            .map(|p| p.join(","))
            .unwrap_or_else(|| "*".to_string());
        let canon = format!(
            "use|{}|ask={}|probes={}|needs={}",
            u.name,
            u.ask.join(","),
            probes,
            u.needs.join(",")
        );
        pins.insert(format!("use:{}", u.name), sha256_hex(canon.as_bytes()));
    }
    if !prog.have.is_empty() {
        let caps: Vec<&str> = prog.have.iter().map(|s| s.as_str()).collect();
        pins.insert("have".to_string(), sha256_hex(caps.join(",").as_bytes()));
    }
    for (attr, cost) in &prog.probe_costs {
        let canon = format!("probe|{attr}|{cost}");
        pins.insert(format!("probe:{attr}"), sha256_hex(canon.as_bytes()));
    }
    for f in &prog.forbids {
        let mut canon = format!(
            "forbids|{}|from={}|to={}|reason={}",
            f.id,
            f.from.join(","),
            f.to.join(","),
            f.reason
        );
        if f.allow_type_imports {
            canon.push_str("|allow_type_imports=true");
        }
        pins.insert(format!("forbids:{}", f.id), sha256_hex(canon.as_bytes()));
    }
    for ch in &prog.changes {
        let canon = format!(
            "change|{}|reason={}|allows={}|expires={}|by={}",
            ch.id,
            ch.reason,
            ch.allows.join(","),
            ch.expires,
            ch.by.as_deref().unwrap_or("")
        );
        pins.insert(format!("change:{}", ch.id), sha256_hex(canon.as_bytes()));
    }
    if !prog.glossaries.is_empty() {
        let mut all_entries: Vec<String> = Vec::new();
        for g in &prog.glossaries {
            let mut terms: Vec<String> = g
                .allow
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .collect();
            terms.sort();
            let g_canon = format!(
                "glossary|id={}|by={}|because={}|allow={}",
                g.id.as_deref().unwrap_or(""),
                g.by.as_deref().unwrap_or(""),
                g.because.as_deref().unwrap_or(""),
                terms.join(",")
            );
            if let Some(gid) = &g.id {
                pins.insert(format!("glossary:{gid}"), sha256_hex(g_canon.as_bytes()));
            }
            all_entries.push(g_canon);
        }
        // Also lock any inline `allow` entries once a human-pinned `glossary` is present,
        // preventing agents from silently sneaking in `allow "..." because "..."` exemptions.
        for a in &prog.allows {
            all_entries.push(format!(
                "allow|term={}|because={}",
                a.term.trim().to_ascii_lowercase(),
                a.because
            ));
        }
        all_entries.sort();
        pins.insert(
            "glossary:terms".to_string(),
            sha256_hex(all_entries.join("\n").as_bytes()),
        );
    }
    for imp in &prog.imports {
        let canon = format!("import|{}", imp.path);
        pins.insert(format!("import:{}", imp.path), sha256_hex(canon.as_bytes()));
    }
    for a in &prog.asks {
        let mut decs: Vec<String> = prog
            .decisions
            .iter()
            .filter(|d| d.ask_id == a.id)
            .map(|d| {
                if d.rejected_alternatives.is_empty() {
                    format!("{}:{}:{}", d.id, d.by, d.decision)
                } else {
                    format!(
                        "{}:{}:{}|rejected={}",
                        d.id,
                        d.by,
                        d.decision,
                        d.rejected_alternatives.join(";")
                    )
                }
            })
            .collect();
        decs.sort();
        let canon = format!(
            "ask|{}|q={}|under={}|rel={}|opts={}|decides={}",
            a.id,
            a.question,
            a.under.as_deref().unwrap_or(""),
            a.relation.as_deref().unwrap_or(""),
            a.options.as_deref().unwrap_or(""),
            decs.join(";")
        );
        pins.insert(format!("ask:{}", a.id), sha256_hex(canon.as_bytes()));
    }

    pins
}

/// Compute canonical SHA-256 pins purely over in-file specification units
/// (`tobe`, `relation`, `subject`, `situation`, `world`, `use`, `have`, `probe`),
/// excluding on-disk `artifact:*` digests. Used by `--git-base <rev>` trust-anchor verification.
pub fn compute_spec_pins_pure(prog: &Program) -> BTreeMap<String, String> {
    compute_pins_pure(prog, &ArtifactMap::new())
}

/// Format a deterministic pin lockfile.
pub fn format_pins(pins: &BTreeMap<String, String>) -> String {
    let mut out = String::from("# praxis-pins v1\n");
    for (k, v) in pins {
        out.push_str(&format!("{k} {v}\n"));
    }
    out
}

/// Parse a pin lockfile generated by `format_pins`.
pub fn parse_pins(input: &str) -> Result<BTreeMap<String, String>, String> {
    let mut pins = BTreeMap::new();
    for (idx, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(' ') else {
            return Err(format!("pins line {}: malformed entry '{line}'", idx + 1));
        };
        let v = v.trim();
        if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("pins line {}: invalid sha256 digest for '{k}'", idx + 1));
        }
        pins.insert(k.to_string(), v.to_string());
    }
    Ok(pins)
}

/// Compare pinned digests against current program digests.
/// Returns every modified or deleted pinned key.
pub fn verify_pins(
    pinned: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<PinDrift> {
    let mut drifts = Vec::new();
    for (k, expected) in pinned {
        match current.get(k) {
            Some(actual) if actual == expected => {}
            Some(actual) => drifts.push(PinDrift::Modified {
                key: k.clone(),
                expected: expected.clone(),
                actual: actual.clone(),
            }),
            None => drifts.push(PinDrift::Deleted {
                key: k.clone(),
                expected: expected.clone(),
            }),
        }
    }
    drifts
}
