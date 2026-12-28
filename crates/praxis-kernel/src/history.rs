//! Module 1 (`history`): Immutable content-addressed Provenance DAG.
//!
//! Enforces three structural invariants:
//! 1. Strict append-only acyclicity (every parent / retract target precedes the event).
//! 2. Circular-evidence blocking: any derivation carrying own or inherited candidate-world
//!    assumptions is preserved in history but refused as independent filtering evidence.
//! 3. K2 human commitment boundary: `commit` records originate exclusively from explicit
//!    `EventKind::Commit` statements and bind to the exact evidence fingerprint at commit time.

use crate::ir::{EventKind, Program, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeStatus {
    ActiveIndependent,
    BlockedCircular { assumptions: BTreeSet<String> },
    Retracted { by: String },
    InvalidatedByAncestor { retracted_ancestors: Vec<String> },
    RetractRecord { target: String },
    CommitActive { actor: String, use_name: String },
    CommitRetracted { actor: String, use_name: String, by: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceNode {
    pub id: String,
    pub seq: usize,
    pub hash: String,
    pub kind_label: String,
    pub parents: Vec<String>,
    pub transitive_assumptions: BTreeSet<String>,
    pub attr: Option<String>,
    pub value: Option<Value>,
    pub status: NodeStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceItem {
    pub event_id: String,
    pub hash: String,
    pub attr: String,
    pub value: Value,
    pub derived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRecord {
    pub event_id: String,
    pub hash: String,
    pub actor: String,
    pub use_name: String,
    pub active: bool,
    pub retracted_by: Option<String>,
    pub evidence_fingerprint_at_commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHistory {
    pub nodes: Vec<ProvenanceNode>,
    pub active_evidence: Vec<EvidenceItem>,
    pub blocked_circular: Vec<ProvenanceNode>,
    pub commits: Vec<CommitRecord>,
    pub retracted_claims: BTreeMap<String, String>,
    pub current_evidence_fingerprint: String,
}

pub fn resolve_history(prog: &Program) -> Result<ResolvedHistory, String> {
    let mut index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut retracted_by: BTreeMap<String, String> = BTreeMap::new();
    let mut retracted_claims: BTreeMap<String, String> = BTreeMap::new();
    let mut node_hashes: Vec<String> = Vec::with_capacity(prog.events.len());
    let mut node_assumptions: Vec<BTreeSet<String>> = Vec::with_capacity(prog.events.len());
    let mut node_parents: Vec<Vec<String>> = Vec::with_capacity(prog.events.len());

    // First pass: validate DAG structure, compute content-addressed SHA-256 hashes,
    // and track active-evidence fingerprint at each commit timestamp.
    let mut commit_fingerprints: BTreeMap<String, String> = BTreeMap::new();
    let mut live_retracted: BTreeSet<String> = BTreeSet::new();

    for (idx, ev) in prog.events.iter().enumerate() {
        let mut parents = Vec::new();
        let mut assumptions = BTreeSet::new();
        let mut canonical = String::new();

        match &ev.kind {
            EventKind::Observe { attr, value, source } => {
                canonical.push_str(&format!(
                    "observe|{}|{}={}|{}",
                    ev.id,
                    attr,
                    value,
                    source.as_deref().unwrap_or("")
                ));
            }
            EventKind::Derive {
                parents: ps,
                assuming,
                attr,
                value,
                note,
            } => {
                for p in ps {
                    let Some(&p_idx) = index_by_id.get(p) else {
                        return Err(format!(
                            "line {}: derive '{}' references unknown or non-preceding parent '{}'",
                            ev.line, ev.id, p
                        ));
                    };
                    if matches!(
                        prog.events[p_idx].kind,
                        EventKind::Retract { .. } | EventKind::Commit { .. }
                    ) {
                        return Err(format!(
                            "line {}: derive '{}' cannot depend on non-evidence event '{}'",
                            ev.line, ev.id, p
                        ));
                    }
                    parents.push(p.clone());
                    for a in &node_assumptions[p_idx] {
                        assumptions.insert(a.clone());
                    }
                }
                for w in assuming {
                    if prog.world_index(w).is_none() {
                        return Err(format!(
                            "line {}: derive '{}' assumes unknown world '{}'",
                            ev.line, ev.id, w
                        ));
                    }
                    assumptions.insert(w.clone());
                }
                let p_hashes: Vec<&str> = parents
                    .iter()
                    .map(|p| node_hashes[index_by_id[p]].as_str())
                    .collect();
                let a_list: Vec<&str> = assumptions.iter().map(|s| s.as_str()).collect();
                canonical.push_str(&format!(
                    "derive|{}|parents=[{}]|assuming=[{}]|{}={}|{}",
                    ev.id,
                    p_hashes.join(","),
                    a_list.join(","),
                    attr,
                    value,
                    note.as_deref().unwrap_or("")
                ));
            }
            EventKind::Retract { target, reason } => {
                if let Some(&t_idx) = index_by_id.get(target) {
                    if matches!(prog.events[t_idx].kind, EventKind::Retract { .. }) {
                        return Err(format!(
                            "line {}: cannot retract another retract event '{}'",
                            ev.line, target
                        ));
                    }
                    parents.push(target.clone());
                    retracted_by.entry(target.clone()).or_insert_with(|| ev.id.clone());
                    live_retracted.insert(target.clone());
                    canonical.push_str(&format!(
                        "retract|{}|target={}|{}",
                        ev.id,
                        node_hashes[t_idx],
                        reason.as_deref().unwrap_or("")
                    ));
                } else if let Some(claim) = prog.claim(target) {
                    if claim.timeline_seq >= ev.timeline_seq {
                        return Err(format!(
                            "line {}: retract '{}' references non-preceding claim '{}'",
                            ev.line, ev.id, target
                        ));
                    }
                    retracted_claims
                        .entry(target.clone())
                        .or_insert_with(|| ev.id.clone());
                    canonical.push_str(&format!(
                        "retract_claim|{}|target={}|{}",
                        ev.id,
                        target,
                        reason.as_deref().unwrap_or("")
                    ));
                } else {
                    return Err(format!(
                        "line {}: retract '{}' references unknown or non-preceding event '{}'",
                        ev.line, ev.id, target
                    ));
                }
            }
            EventKind::Commit {
                actor,
                use_name,
                note,
            } => {
                if prog.use_spec(use_name).is_none() && prog.tobe(use_name).is_none() {
                    return Err(format!(
                        "line {}: commit '{}' references unknown use or tobe '{}'",
                        ev.line, ev.id, use_name
                    ));
                }
                let fp = compute_active_evidence_fingerprint(
                    &prog.events[..idx],
                    &node_hashes,
                    &node_assumptions,
                    &node_parents,
                    &index_by_id,
                    &live_retracted,
                );
                commit_fingerprints.insert(ev.id.clone(), fp.clone());
                canonical.push_str(&format!(
                    "commit|{}|by={}|on={}|fp={}|{}",
                    ev.id,
                    actor,
                    use_name,
                    fp,
                    note.as_deref().unwrap_or("")
                ));
            }
        }

        let hash = sha256_hex(canonical.as_bytes());
        index_by_id.insert(ev.id.clone(), idx);
        node_hashes.push(hash);
        node_assumptions.push(assumptions);
        node_parents.push(parents);
    }

    // Second pass: compute final node statuses, active independent evidence, and commits.
    let mut nodes = Vec::with_capacity(prog.events.len());
    let mut active_evidence = Vec::new();
    let mut blocked_circular = Vec::new();
    let mut commits = Vec::new();
    let mut invalid_cache: Vec<Vec<String>> = vec![Vec::new(); prog.events.len()];

    for (idx, ev) in prog.events.iter().enumerate() {
        let mut retracted_ancestors = BTreeSet::new();
        for p in &node_parents[idx] {
            let p_idx = index_by_id[p];
            if retracted_by.contains_key(p) {
                retracted_ancestors.insert(p.clone());
            }
            for anc in &invalid_cache[p_idx] {
                retracted_ancestors.insert(anc.clone());
            }
        }
        let retracted_anc_vec: Vec<String> = retracted_ancestors.into_iter().collect();
        invalid_cache[idx] = retracted_anc_vec.clone();

        let (kind_label, attr, value, status) = match &ev.kind {
            EventKind::Observe { attr, value, .. } => {
                let st = if let Some(by) = retracted_by.get(&ev.id) {
                    NodeStatus::Retracted { by: by.clone() }
                } else {
                    active_evidence.push(EvidenceItem {
                        event_id: ev.id.clone(),
                        hash: node_hashes[idx].clone(),
                        attr: attr.clone(),
                        value: value.clone(),
                        derived: false,
                    });
                    NodeStatus::ActiveIndependent
                };
                ("observe".to_string(), Some(attr.clone()), Some(value.clone()), st)
            }
            EventKind::Derive { attr, value, .. } => {
                let st = if let Some(by) = retracted_by.get(&ev.id) {
                    NodeStatus::Retracted { by: by.clone() }
                } else if !retracted_anc_vec.is_empty() {
                    NodeStatus::InvalidatedByAncestor {
                        retracted_ancestors: retracted_anc_vec,
                    }
                } else if !node_assumptions[idx].is_empty() {
                    NodeStatus::BlockedCircular {
                        assumptions: node_assumptions[idx].clone(),
                    }
                } else {
                    active_evidence.push(EvidenceItem {
                        event_id: ev.id.clone(),
                        hash: node_hashes[idx].clone(),
                        attr: attr.clone(),
                        value: value.clone(),
                        derived: true,
                    });
                    NodeStatus::ActiveIndependent
                };
                ("derive".to_string(), Some(attr.clone()), Some(value.clone()), st)
            }
            EventKind::Retract { target, .. } => (
                "retract".to_string(),
                None,
                None,
                NodeStatus::RetractRecord {
                    target: target.clone(),
                },
            ),
            EventKind::Commit { actor, use_name, .. } => {
                let fp = commit_fingerprints[&ev.id].clone();
                let st = if let Some(by) = retracted_by.get(&ev.id) {
                    commits.push(CommitRecord {
                        event_id: ev.id.clone(),
                        hash: node_hashes[idx].clone(),
                        actor: actor.clone(),
                        use_name: use_name.clone(),
                        active: false,
                        retracted_by: Some(by.clone()),
                        evidence_fingerprint_at_commit: fp,
                    });
                    NodeStatus::CommitRetracted {
                        actor: actor.clone(),
                        use_name: use_name.clone(),
                        by: by.clone(),
                    }
                } else {
                    commits.push(CommitRecord {
                        event_id: ev.id.clone(),
                        hash: node_hashes[idx].clone(),
                        actor: actor.clone(),
                        use_name: use_name.clone(),
                        active: true,
                        retracted_by: None,
                        evidence_fingerprint_at_commit: fp,
                    });
                    NodeStatus::CommitActive {
                        actor: actor.clone(),
                        use_name: use_name.clone(),
                    }
                };
                ("commit".to_string(), None, None, st)
            }
        };

        let node = ProvenanceNode {
            id: ev.id.clone(),
            seq: ev.seq,
            hash: node_hashes[idx].clone(),
            kind_label,
            parents: node_parents[idx].clone(),
            transitive_assumptions: node_assumptions[idx].clone(),
            attr,
            value,
            status,
        };
        if matches!(node.status, NodeStatus::BlockedCircular { .. }) {
            blocked_circular.push(node.clone());
        }
        nodes.push(node);
    }

    let current_fp = fingerprint_from_hashes(active_evidence.iter().map(|e| e.hash.as_str()));

    Ok(ResolvedHistory {
        nodes,
        active_evidence,
        blocked_circular,
        commits,
        retracted_claims,
        current_evidence_fingerprint: current_fp,
    })
}

fn compute_active_evidence_fingerprint(
    prefix: &[crate::ir::Event],
    hashes: &[String],
    assumptions: &[BTreeSet<String>],
    parents: &[Vec<String>],
    index_by_id: &BTreeMap<String, usize>,
    retracted: &BTreeSet<String>,
) -> String {
    let mut invalid = vec![false; prefix.len()];
    let mut active_hashes = Vec::new();
    for (idx, ev) in prefix.iter().enumerate() {
        let anc_invalid = parents[idx]
            .iter()
            .any(|p| retracted.contains(p) || invalid[index_by_id[p]]);
        invalid[idx] = retracted.contains(&ev.id) || anc_invalid;
        if invalid[idx] {
            continue;
        }
        match ev.kind {
            EventKind::Observe { .. } => active_hashes.push(hashes[idx].as_str()),
            EventKind::Derive { .. } if assumptions[idx].is_empty() => {
                active_hashes.push(hashes[idx].as_str());
            }
            _ => {}
        }
    }
    fingerprint_from_hashes(active_hashes.into_iter())
}

fn fingerprint_from_hashes<'a>(hashes: impl Iterator<Item = &'a str>) -> String {
    let joined: Vec<&str> = hashes.collect();
    sha256_hex(joined.join("|").as_bytes())
}

/// Deterministic SHA-256 normalizing CRLF (`\r\n`) to LF (`\n`) for valid UTF-8 text files
/// (matching cross-platform Git checkouts), while hashing binary / non-UTF-8 or NUL-containing
/// files over their exact raw bytes. Zero allocation on already-LF text files.
pub fn sha256_normalized_text_or_raw(data: &[u8]) -> String {
    if !data.contains(&0) && std::str::from_utf8(data).is_ok() {
        let has_crlf = data.windows(2).any(|w| w == b"\r\n");
        if has_crlf {
            let mut normalized = Vec::with_capacity(data.len());
            let mut i = 0usize;
            while i < data.len() {
                if data[i] == b'\r' && i + 1 < data.len() && data[i + 1] == b'\n' {
                    normalized.push(b'\n');
                    i += 2;
                } else {
                    normalized.push(data[i]);
                    i += 1;
                }
            }
            return sha256_hex(&normalized);
        }
    }
    sha256_hex(data)
}

/// Zero-dependency FIPS 180-4 SHA-256 implementation.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    buf.extend_from_slice(data);
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}
