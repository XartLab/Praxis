//! `scale` (`PX 0.6`): Minimal zero-I/O TCB Possibility-Space Scale Kernel.
//! Non-TCB rendering and finite-world unfolding helpers live in `praxis-tools::scale_tools`.

use crate::history::sha256_hex;
use crate::ir::{escape_str, Modality};
use crate::pin::PinDrift;
use crate::trust::{AssumptionGroup, EvidenceCalibration, NumberedAssumption};
use std::collections::{BTreeMap, BTreeSet};

pub const ERR_SCALE_TAMPER: &str = "E_SCALE_TAMPER";
pub const ERR_UNCALIBRATED_CLOSED: &str = "E_UNCALIBRATED_CLOSED";
pub const ERR_SCALE_CIRCULAR_EVIDENCE: &str = "E_SCALE_CIRCULAR_EVIDENCE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PossibilityState { Open, Closed, Unprobed }
impl PossibilityState {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() { "open" => Some(Self::Open), "closed" => Some(Self::Closed), "unprobed" | "sorry" => Some(Self::Unprobed), _ => None }
    }
    pub fn as_str(self) -> &'static str { match self { Self::Open => "Open", Self::Closed => "Closed", Self::Unprobed => "Unprobed" } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReferenceStance { MustOpen, MustClose, PermittedImpl, PermittedNondet, Vague, Unset }
impl ReferenceStance {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "must_open" | "mustopen" => Some(Self::MustOpen), "must_close" | "mustclose" => Some(Self::MustClose),
            "permitted_impl" | "permittedimpl" => Some(Self::PermittedImpl), "permitted_nondet" | "permittednondet" => Some(Self::PermittedNondet),
            "vague" => Some(Self::Vague), "unset" => Some(Self::Unset), _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::MustOpen => "MustOpen", Self::MustClose => "MustClose", Self::PermittedImpl => "PermittedImpl", Self::PermittedNondet => "PermittedNondet", Self::Vague => "Vague", Self::Unset => "Unset" }
    }
    pub fn collides_with(self, other: Self) -> bool {
        if self == other || matches!(self, Self::Unset | Self::Vague) || matches!(other, Self::Unset | Self::Vague) { return false; }
        matches!((self, other),
            (Self::MustOpen, Self::MustClose) | (Self::MustClose, Self::MustOpen) | (Self::MustOpen, Self::PermittedImpl)
            | (Self::MustOpen, Self::PermittedNondet) | (Self::PermittedImpl, Self::MustOpen) | (Self::PermittedNondet, Self::MustOpen)
            | (Self::MustClose, Self::PermittedImpl) | (Self::MustClose, Self::PermittedNondet)
            | (Self::PermittedImpl, Self::MustClose) | (Self::PermittedNondet, Self::MustClose))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OriginKind { HumanTobe, ProductClaim, CodeSymmetry, Been, UnfoldedSweep }
impl OriginKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "human_tobe" | "humantobe" => Some(Self::HumanTobe), "product_claim" | "productclaim" => Some(Self::ProductClaim),
            "code_symmetry" | "codesymmetry" => Some(Self::CodeSymmetry), "been" => Some(Self::Been),
            "unfolded_sweep" | "unfoldedsweep" => Some(Self::UnfoldedSweep), _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self { Self::HumanTobe => "HumanTobe", Self::ProductClaim => "ProductClaim", Self::CodeSymmetry => "CodeSymmetry", Self::Been => "Been", Self::UnfoldedSweep => "UnfoldedSweep" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundOrigin { pub kind: OriginKind, pub source_ref: String, pub ai_assembled: bool }
impl GroundOrigin { pub fn display(&self) -> String { format!("{} @ {}", self.kind.as_str(), self.source_ref) } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProbeTier { Tier0, Tier1, Tier2 }
impl ProbeTier {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() { "tier0" | "0" => Some(Self::Tier0), "tier1" | "1" => Some(Self::Tier1), "tier2" | "2" => Some(Self::Tier2), _ => None }
    }
    pub fn as_str(self) -> &'static str { match self { Self::Tier0 => "tier0", Self::Tier1 => "tier1", Self::Tier2 => "tier2" } }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPossibility { pub state: PossibilityState, pub modality: Modality, pub witness: String, pub calibrated: bool, pub circular: bool, pub tier: ProbeTier, pub horizon_note: Option<String> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterfactualAblation { pub slice_anchor: String, pub base_state: PossibilityState, pub ablated_state: PossibilityState, pub witness: String }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupportVerdict { NotAblated, LoadBearingPreventsCollapse { anchor: String }, LoadBearingPreventsOverflow { anchor: String }, BehaviorallyActive { anchor: String }, ModallyInertWithinHorizon { anchor: String }, UnprobedSupport { anchor: String } }
impl SupportVerdict {
    pub fn display(&self) -> String {
        match self {
            Self::NotAblated => "NotAblated".to_string(),
            Self::LoadBearingPreventsCollapse { anchor } => format!("LoadBearing(PreventsCollapse) @ {anchor}"),
            Self::LoadBearingPreventsOverflow { anchor } => format!("LoadBearing(PreventsOverflow) @ {anchor}"),
            Self::BehaviorallyActive { anchor } => format!("BehaviorallyActive @ {anchor}"),
            Self::ModallyInertWithinHorizon { anchor } => format!("ModallyInertWithinHorizon @ {anchor}"),
            Self::UnprobedSupport { anchor } => format!("UnprobedSupport @ {anchor}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoricityGround { CurrentWave, BeenAnchored { prior_ref: String }, IntentPhaseCollision { prior_ref: String, current_ref: String }, EverBroke { broke_note: String } }
impl HistoricityGround {
    pub fn display(&self) -> String {
        match self { Self::CurrentWave => "CurrentWave".to_string(), Self::BeenAnchored { prior_ref } => format!("BeenAnchored({prior_ref})"), Self::IntentPhaseCollision { .. } => "IntentPhaseCollision(ReRead)".to_string(), Self::EverBroke { broke_note } => format!("EverBroke({broke_note})") }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorStance { pub stance: ReferenceStance, pub origin_ref: String, pub retracted: bool }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseCollision { pub kind: String, pub mus: Vec<String>, pub mcs_preserved: Vec<String>, pub prior_support: Option<SupportVerdict>, pub resolution_options: Vec<String> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleViolation { pub code: &'static str, pub detail: String, pub is_tamper: bool }
impl ScaleViolation {
    pub fn display(&self) -> String { if self.is_tamper { format!("{}(EXIT_3): {}", self.code, self.detail) } else { format!("{}: {}", self.code, self.detail) } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScaleReadingKind { ScaleRejected, PhaseCollision, VaguePending, DarkHorizon, UnfoldedOpen, UnfoldedClosed, WitnessedOpen, WitnessedClosed, Collapse, Overflow, PermittedObserved }
impl ScaleReadingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScaleRejected => "ScaleRejected(IntegrityViolation)", Self::PhaseCollision => "PhaseCollision(ReReadRequired)",
            Self::VaguePending => "VaguePending(HumanDecision)", Self::DarkHorizon => "DarkHorizon(Sorry)",
            Self::UnfoldedOpen => "Unfolded:Open", Self::UnfoldedClosed => "Unfolded:Closed",
            Self::WitnessedOpen => "WitnessedOpen", Self::WitnessedClosed => "WitnessedClosed",
            Self::Collapse => "Collapse(HollowPromise)", Self::Overflow => "Overflow(BoundaryBreach)", Self::PermittedObserved => "Permitted(Observed)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleEntry { pub prop_id: String, pub description: String, pub stance: ReferenceStance, pub origin: GroundOrigin, pub observed: ObservedPossibility, pub prior: Option<PriorStance>, pub ablation: Option<CounterfactualAblation>, pub ever_broke: Option<String>, pub probe_spec: String }
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScaleDocument { pub entries: Vec<ScaleEntry> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleReading { pub prop_id: String, pub description: String, pub reading: ScaleReadingKind, pub stance: ReferenceStance, pub observed: PossibilityState, pub tier: ProbeTier, pub ground_origin: GroundOrigin, pub ground_modality: Modality, pub ground_support: SupportVerdict, pub ground_historicity: HistoricityGround, pub witness: String, pub hard_violations: Vec<ScaleViolation>, pub phase_collision: Option<PhaseCollision>, pub stance_pin_sha256: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleReport { pub kernel_version: &'static str, pub kernel_build_id: &'static str, pub kernel_checked: bool, pub tamper_detected: bool, pub pin_status: String, pub pin_drifts: Vec<PinDrift>, pub readings: Vec<ScaleReading>, pub assumptions: Vec<NumberedAssumption>, pub summary_counts: BTreeMap<String, usize> }

pub fn compute_entry_pin(entry: &ScaleEntry) -> String {
    let canon = format!("scale|{}|stance={}|origin={}|ref={}|probe={}", entry.prop_id, entry.stance.as_str(), entry.origin.kind.as_str(), entry.origin.source_ref, entry.probe_spec);
    sha256_hex(canon.as_bytes())
}

pub fn compute_scale_pins_pure(doc: &ScaleDocument) -> BTreeMap<String, String> {
    doc.entries.iter().map(|e| (format!("scale:{}", e.prop_id), compute_entry_pin(e))).collect()
}

pub fn evaluate_support(stance: ReferenceStance, ablation: Option<&CounterfactualAblation>) -> SupportVerdict {
    let Some(ab) = ablation else { return SupportVerdict::NotAblated; };
    let anchor = ab.slice_anchor.clone();
    if ab.base_state == PossibilityState::Unprobed || ab.ablated_state == PossibilityState::Unprobed { return SupportVerdict::UnprobedSupport { anchor }; }
    if ab.base_state == ab.ablated_state { return SupportVerdict::ModallyInertWithinHorizon { anchor }; }
    if stance == ReferenceStance::MustOpen && ab.base_state == PossibilityState::Open && ab.ablated_state == PossibilityState::Closed { return SupportVerdict::LoadBearingPreventsCollapse { anchor }; }
    if stance == ReferenceStance::MustClose && ab.base_state == PossibilityState::Closed && ab.ablated_state == PossibilityState::Open { return SupportVerdict::LoadBearingPreventsOverflow { anchor }; }
    SupportVerdict::BehaviorallyActive { anchor }
}

pub fn weigh_entry(entry: &ScaleEntry, locked_pin_hash: Option<&str>, sibling_preserved_ids: &[String]) -> ScaleReading {
    let actual_pin = compute_entry_pin(entry);
    let mut hard_violations = Vec::new();
    if let Some(exp) = locked_pin_hash {
        if exp != actual_pin {
            hard_violations.push(ScaleViolation { code: ERR_SCALE_TAMPER, detail: format!("locked stance/probe for '{}' mutated without human re-pin ({}.. != {}..)", entry.prop_id, &exp[..exp.len().min(12)], &actual_pin[..actual_pin.len().min(12)]), is_tamper: true });
        }
    }
    if entry.observed.state == PossibilityState::Closed && !entry.observed.calibrated {
        hard_violations.push(ScaleViolation { code: ERR_UNCALIBRATED_CLOSED, detail: format!("probe for '{}' asserted Closed without calibrated Open/Closed baseline", entry.prop_id), is_tamper: false });
    }
    if entry.observed.circular {
        hard_violations.push(ScaleViolation { code: ERR_SCALE_CIRCULAR_EVIDENCE, detail: format!("observation for '{}' is circularly derived from its own assumption", entry.prop_id), is_tamper: false });
    }
    let ground_support = evaluate_support(entry.stance, entry.ablation.as_ref());
    let mut phase_collision = None;
    let ground_historicity = if let Some(b) = &entry.ever_broke {
        HistoricityGround::EverBroke { broke_note: b.clone() }
    } else if let Some(p) = &entry.prior {
        if !p.retracted && p.stance.collides_with(entry.stance) {
            phase_collision = Some(PhaseCollision {
                kind: "IntentPhaseCollision(ReRead)".to_string(),
                mus: vec![format!("{}:{}", p.origin_ref, p.stance.as_str()), format!("{}:{}", entry.origin.source_ref, entry.stance.as_str())],
                mcs_preserved: sibling_preserved_ids.to_vec(),
                prior_support: entry.ablation.as_ref().map(|ab| evaluate_support(p.stance, Some(ab))),
                resolution_options: vec!["Retract(t1)+ReAnchor(t2)".to_string(), "Keep(t1)".to_string()],
            });
            HistoricityGround::IntentPhaseCollision { prior_ref: p.origin_ref.clone(), current_ref: entry.origin.source_ref.clone() }
        } else { HistoricityGround::BeenAnchored { prior_ref: p.origin_ref.clone() } }
    } else { HistoricityGround::CurrentWave };
    let reading = if !hard_violations.is_empty() { ScaleReadingKind::ScaleRejected }
        else if phase_collision.is_some() { ScaleReadingKind::PhaseCollision }
        else if entry.stance == ReferenceStance::Vague { ScaleReadingKind::VaguePending }
        else if entry.observed.state == PossibilityState::Unprobed { ScaleReadingKind::DarkHorizon }
        else {
            match (entry.stance, entry.observed.state) {
                (ReferenceStance::Unset, PossibilityState::Open) => ScaleReadingKind::UnfoldedOpen,
                (ReferenceStance::Unset, PossibilityState::Closed) => ScaleReadingKind::UnfoldedClosed,
                (ReferenceStance::MustOpen, PossibilityState::Open) => ScaleReadingKind::WitnessedOpen,
                (ReferenceStance::MustOpen, PossibilityState::Closed) => ScaleReadingKind::Collapse,
                (ReferenceStance::MustClose, PossibilityState::Closed) => ScaleReadingKind::WitnessedClosed,
                (ReferenceStance::MustClose, PossibilityState::Open) => ScaleReadingKind::Overflow,
                (ReferenceStance::PermittedImpl | ReferenceStance::PermittedNondet, _) => ScaleReadingKind::PermittedObserved,
                (_, PossibilityState::Unprobed) => ScaleReadingKind::DarkHorizon,
                (ReferenceStance::Vague, _) => ScaleReadingKind::VaguePending,
            }
        };
    ScaleReading {
        prop_id: entry.prop_id.clone(), description: entry.description.clone(), reading, stance: entry.stance,
        observed: entry.observed.state, tier: entry.observed.tier, ground_origin: entry.origin.clone(),
        ground_modality: entry.observed.modality, ground_support, ground_historicity,
        witness: entry.observed.witness.clone(), hard_violations, phase_collision, stance_pin_sha256: actual_pin,
    }
}

pub fn weigh_scale_document(doc: &ScaleDocument, locked_pins: Option<&BTreeMap<String, String>>) -> ScaleReport {
    let colliding: BTreeSet<&str> = doc.entries.iter().filter_map(|e| e.prior.as_ref().filter(|p| !p.retracted && p.stance.collides_with(e.stance)).map(|_| e.prop_id.as_str())).collect();
    let preserved: Vec<String> = doc.entries.iter().filter(|e| !colliding.contains(e.prop_id.as_str())).map(|e| e.prop_id.clone()).collect();
    let actual_pins = compute_scale_pins_pure(doc);
    let (mut pin_drifts, mut tamper_detected) = (Vec::new(), false);
    if let Some(exp_map) = locked_pins {
        for (k, exp) in exp_map.iter().filter(|(k, _)| k.starts_with("scale:")) {
            match actual_pins.get(k) {
                None => { pin_drifts.push(PinDrift::Deleted { key: k.clone(), expected: exp.clone() }); tamper_detected = true; }
                Some(act) if act != exp => { pin_drifts.push(PinDrift::Modified { key: k.clone(), expected: exp.clone(), actual: act.clone() }); tamper_detected = true; }
                _ => {}
            }
        }
    }
    let (mut readings, mut assumptions, mut summary_counts) = (Vec::with_capacity(doc.entries.len()), Vec::new(), BTreeMap::new());
    let (mut a_seq, mut m_seq, mut h_seq) = (0usize, 0usize, 0usize);
    for entry in &doc.entries {
        let pin_key = format!("scale:{}", entry.prop_id);
        let r = weigh_entry(entry, locked_pins.and_then(|m| m.get(&pin_key).map(String::as_str)), &preserved);
        if r.hard_violations.iter().any(|v| v.is_tamper) { tamper_detected = true; }
        *summary_counts.entry(r.reading.as_str().to_string()).or_insert(0) += 1;
        if entry.origin.ai_assembled {
            a_seq += 1;
            assumptions.push(NumberedAssumption {
                id: format!("A{a_seq}"), group: AssumptionGroup::ArtifactOrCommand, category: "AI_ASSEMBLED_STANCE", entity: entry.prop_id.clone(),
                summary: format!("AI-extracted stance/probe from {}({}) requires human semantic calibration", entry.origin.kind.as_str(), entry.origin.source_ref),
                evidence_basis: format!("origin={}, tier={}", entry.origin.display(), entry.observed.tier.as_str()), calibration: EvidenceCalibration::Manual,
                affected_relations: vec![entry.prop_id.clone()], breakable_by: "Human semantic review or pinning canonical HumanTobe stance".to_string(), agent_exploitable: true,
            });
        }
        if let Some(note) = entry.observed.horizon_note.as_ref().filter(|s| !s.trim().is_empty()) {
            m_seq += 1;
            assumptions.push(NumberedAssumption {
                id: format!("M{m_seq}"), group: AssumptionGroup::ModalityOrModel, category: "BOUNDED_HORIZON", entity: entry.prop_id.clone(),
                summary: format!("Probed horizon bounded ({note})"), evidence_basis: format!("modality={}, tier={}", entry.observed.modality.as_str(), entry.observed.tier.as_str()),
                calibration: EvidenceCalibration::Measured, affected_relations: vec![entry.prop_id.clone()], breakable_by: "Running higher-tier probe over expanded horizon".to_string(), agent_exploitable: false,
            });
        }
        if matches!(r.reading, ScaleReadingKind::DarkHorizon | ScaleReadingKind::VaguePending | ScaleReadingKind::PhaseCollision) {
            h_seq += 1;
            assumptions.push(NumberedAssumption {
                id: format!("H{h_seq}"), group: AssumptionGroup::HumanBoundary,
                category: match r.reading { ScaleReadingKind::DarkHorizon => "DARK_HORIZON_SORRY", ScaleReadingKind::VaguePending => "VAGUE_HUMAN_DECISION", _ => "INTENT_PHASE_COLLISION" },
                entity: entry.prop_id.clone(), summary: format!("{} on '{}'", r.reading.as_str(), entry.prop_id), evidence_basis: r.ground_historicity.display(),
                calibration: EvidenceCalibration::MachineChecked, affected_relations: vec![entry.prop_id.clone()], breakable_by: "Human calibration or resolution decision".to_string(), agent_exploitable: false,
            });
        }
        readings.push(r);
    }
    let any_viol = tamper_detected || readings.iter().any(|r| !r.hard_violations.is_empty());
    let pin_status = match locked_pins {
        None => "unpinned".to_string(),
        Some(m) if pin_drifts.is_empty() && !tamper_detected => format!("verified({} scale pins)", m.keys().filter(|k| k.starts_with("scale:")).count()),
        Some(_) => format!("tamper_detected({} drift(s))", pin_drifts.len()),
    };
    ScaleReport { kernel_version: "0.6.0", kernel_build_id: crate::PRAXIS_KERNEL_BUILD_ID, kernel_checked: !any_viol, tamper_detected, pin_status, pin_drifts, readings, assumptions, summary_counts }
}

pub fn parse_scale_document(input: &str) -> Result<ScaleDocument, String> {
    let (mut entries, mut seen_ids, lines, mut idx) = (Vec::new(), BTreeSet::new(), input.lines().collect::<Vec<_>>(), 0usize);
    while idx < lines.len() {
        let ln = idx + 1;
        let trimmed = strip_comment(lines[idx]).trim();
        if trimmed.is_empty() { idx += 1; continue; }
        let rest = trimmed.strip_prefix("scale ").ok_or_else(|| format!("line {ln}: expected 'scale <id> ... {{'"))?;
        let (prop_id, after_id) = split_ident(rest.trim()).ok_or_else(|| format!("line {ln}: missing prop_id"))?;
        if !seen_ids.insert(prop_id.to_string()) { return Err(format!("line {ln}: duplicate scale prop_id '{prop_id}'")); }
        let (description, tail) = if after_id.trim().starts_with('"') { parse_quoted(after_id.trim()).ok_or_else(|| format!("line {ln}: unterminated string"))? } else { (String::new(), after_id.trim()) };
        if tail.trim() != "{" { return Err(format!("line {ln}: expected '{{' for '{prop_id}'")); }
        idx += 1;
        let (mut f, mut closed) = (BTreeMap::new(), false);
        while idx < lines.len() {
            let bln = idx + 1;
            let raw = strip_comment(lines[idx]).trim();
            idx += 1;
            if raw.is_empty() { continue; }
            if raw == "}" { closed = true; break; }
            let (kr, vr) = raw.split_once('=').ok_or_else(|| format!("line {bln}: expected 'key = value'"))?;
            let (k, vt) = (kr.trim().to_ascii_lowercase(), vr.trim().trim_end_matches(',').trim());
            let v = if vt.starts_with('"') {
                let (u, t) = parse_quoted(vt).ok_or_else(|| format!("line {bln}: bad string for '{k}'"))?;
                if !t.trim().is_empty() { return Err(format!("line {bln}: trailing tokens for '{k}'")); }
                u
            } else { vt.to_string() };
            f.insert(k, v);
        }
        if !closed { return Err(format!("line {ln}: unclosed scale block '{prop_id}'")); }
        let stance = ReferenceStance::parse(f.get("stance").ok_or_else(|| format!("scale '{prop_id}': missing stance"))?).ok_or_else(|| format!("scale '{prop_id}': bad stance"))?;
        let origin_kind = OriginKind::parse(f.get("origin").ok_or_else(|| format!("scale '{prop_id}': missing origin"))?).ok_or_else(|| format!("scale '{prop_id}': bad origin"))?;
        let obs_state = PossibilityState::parse(f.get("observed").ok_or_else(|| format!("scale '{prop_id}': missing observed"))?).ok_or_else(|| format!("scale '{prop_id}': bad observed"))?;
        let modality = Modality::parse(&f.get("modality").ok_or_else(|| format!("scale '{prop_id}': missing modality"))?.to_ascii_lowercase()).ok_or_else(|| format!("scale '{prop_id}': bad modality"))?;
        let tier = match f.get("tier") { Some(t) => ProbeTier::parse(t).ok_or_else(|| format!("scale '{prop_id}': bad tier"))?, None => ProbeTier::Tier1 };
        let prior = match f.get("prior_stance") {
            Some(ps) => Some(PriorStance { stance: ReferenceStance::parse(ps).ok_or_else(|| format!("scale '{prop_id}': bad prior_stance"))?, origin_ref: f.get("prior_ref").cloned().unwrap_or_else(|| "tobe:prior".to_string()), retracted: parse_bool(f.get("prior_retracted"), false, prop_id, "prior_retracted")? }),
            None => None,
        };
        let ablation = match f.get("ablate_anchor").filter(|s| !s.is_empty()) {
            Some(anchor) => Some(CounterfactualAblation { slice_anchor: anchor.clone(), base_state: PossibilityState::parse(f.get("ablate_base").ok_or_else(|| format!("scale '{prop_id}': missing ablate_base"))?).ok_or_else(|| format!("scale '{prop_id}': bad ablate_base"))?, ablated_state: PossibilityState::parse(f.get("ablate_after").ok_or_else(|| format!("scale '{prop_id}': missing ablate_after"))?).ok_or_else(|| format!("scale '{prop_id}': bad ablate_after"))?, witness: f.get("ablate_witness").cloned().unwrap_or_default() }),
            None => None,
        };
        entries.push(ScaleEntry {
            prop_id: prop_id.to_string(), description, stance,
            origin: GroundOrigin { kind: origin_kind, source_ref: f.get("source").cloned().unwrap_or_else(|| "unspecified".to_string()), ai_assembled: parse_bool(f.get("ai_assembled"), false, prop_id, "ai_assembled")? },
            observed: ObservedPossibility { state: obs_state, modality, witness: f.get("witness").cloned().unwrap_or_default(), calibrated: parse_bool(f.get("calibrated"), false, prop_id, "calibrated")?, circular: parse_bool(f.get("circular"), false, prop_id, "circular")?, tier, horizon_note: f.get("horizon").cloned().filter(|s| !s.is_empty()) },
            prior, ablation, ever_broke: f.get("ever_broke").cloned().filter(|s| !s.is_empty()), probe_spec: f.get("probe").cloned().unwrap_or_default(),
        });
    }
    if entries.is_empty() { return Err("E_EMPTY_CHECK: scale document contains 0 scale entries".to_string()); }
    Ok(ScaleDocument { entries })
}

fn strip_comment(line: &str) -> &str {
    let (mut in_s, mut esc, b, mut i) = (false, false, line.as_bytes(), 0);
    while i < b.len() {
        if in_s { if esc { esc = false; } else if b[i] == b'\\' { esc = true; } else if b[i] == b'"' { in_s = false; } }
        else if b[i] == b'"' { in_s = true; }
        else if b[i] == b'#' || (b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/') { return &line[..i]; }
        i += 1;
    }
    line
}
fn split_ident(s: &str) -> Option<(&str, &str)> {
    let end = s.char_indices().take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')).last().map(|(i, c)| i + c.len_utf8())?;
    Some((&s[..end], &s[end..]))
}
fn parse_quoted(s: &str) -> Option<(String, &str)> {
    let mut chars = s.char_indices();
    if chars.next()?.1 != '"' { return None; }
    let (mut out, mut esc) = (String::new(), false);
    for (idx, c) in chars {
        if esc { out.push(match c { 'n' => '\n', 'r' => '\r', 't' => '\t', '"' => '"', '\\' => '\\', o => o }); esc = false; }
        else if c == '\\' { esc = true; } else if c == '"' { return Some((out, &s[idx + 1..])); } else { out.push(c); }
    }
    None
}
fn parse_bool(v: Option<&String>, def: bool, id: &str, k: &str) -> Result<bool, String> {
    match v.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok(def), Some(ref s) if matches!(s.as_str(), "true" | "1" | "yes") => Ok(true),
        Some(ref s) if matches!(s.as_str(), "false" | "0" | "no") => Ok(false), Some(o) => Err(format!("scale '{id}': invalid bool '{o}' for '{k}'")),
    }
}

pub fn scale_report_to_json(report: &ScaleReport) -> String {
    let summary: Vec<String> = report.summary_counts.iter().map(|(k, v)| format!("\"{}\":{}", escape_str(k), v)).collect();
    let readings: Vec<String> = report.readings.iter().map(|r| {
        let viols: Vec<String> = r.hard_violations.iter().map(|v| format!("{{\"code\":\"{}\",\"detail\":\"{}\",\"tamper\":{}}}", escape_str(v.code), escape_str(&v.detail), v.is_tamper)).collect();
        let pc = match &r.phase_collision {
            None => "null".to_string(),
            Some(p) => format!("{{\"kind\":\"{}\",\"mus\":[{}],\"mcs_preserved\":[{}],\"prior_support\":{},\"resolution_options\":[{}]}}",
                escape_str(&p.kind), p.mus.iter().map(|x| format!("\"{}\"", escape_str(x))).collect::<Vec<_>>().join(","),
                p.mcs_preserved.iter().map(|x| format!("\"{}\"", escape_str(x))).collect::<Vec<_>>().join(","),
                p.prior_support.as_ref().map(|s| format!("\"{}\"", escape_str(&s.display()))).unwrap_or_else(|| "null".to_string()),
                p.resolution_options.iter().map(|x| format!("\"{}\"", escape_str(x))).collect::<Vec<_>>().join(",")),
        };
        format!("{{\"prop_id\":\"{}\",\"description\":\"{}\",\"reading\":\"{}\",\"stance\":\"{}\",\"observed\":\"{}\",\"tier\":\"{}\",\"ground_origin\":\"{}\",\"ai_assembled\":{},\"ground_modality\":\"{}\",\"ground_support\":\"{}\",\"ground_historicity\":\"{}\",\"witness\":\"{}\",\"stance_pin_sha256\":\"{}\",\"hard_violations\":[{}],\"phase_collision\":{}}}",
            escape_str(&r.prop_id), escape_str(&r.description), escape_str(r.reading.as_str()), escape_str(r.stance.as_str()), escape_str(r.observed.as_str()),
            escape_str(r.tier.as_str()), escape_str(&r.ground_origin.display()), r.ground_origin.ai_assembled, escape_str(r.ground_modality.as_str()),
            escape_str(&r.ground_support.display()), escape_str(&r.ground_historicity.display()), escape_str(&r.witness), escape_str(&r.stance_pin_sha256), viols.join(","), pc)
    }).collect();
    let assumps: Vec<String> = report.assumptions.iter().map(|a| format!("{{\"id\":\"{}\",\"display_id\":\"{}\",\"category\":\"{}\",\"calibration\":\"{}\",\"entity\":\"{}\",\"summary\":\"{}\",\"agent_exploitable\":{}}}", escape_str(&a.id), escape_str(&a.display_id()), escape_str(a.category), escape_str(a.calibration.as_str()), escape_str(&a.entity), escape_str(&a.summary), a.agent_exploitable)).collect();
    format!("{{\"kernel_version\":\"{}\",\"kernel_build_id\":\"{}\",\"kernel_checked\":{},\"tamper_detected\":{},\"pin_status\":\"{}\",\"summary_counts\":{{{}}},\"readings\":[{}],\"assumptions\":[{}]}}",
        escape_str(report.kernel_version), escape_str(report.kernel_build_id), report.kernel_checked, report.tamper_detected, escape_str(&report.pin_status), summary.join(","), readings.join(","), assumps.join(","))
}
