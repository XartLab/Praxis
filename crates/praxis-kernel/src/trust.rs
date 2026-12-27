//! Single-point trust admission token & numbered exogenous assumption ledger (`CLAIM` paradigm).
//!
//! Directly models two core Rattle/AnTT soundness mechanisms:
//! 1. `TrustedAdmission::granted_by_user`: the ONLY constructor for bypassing full kernel checks
//!    (e.g., `--allow-spec-edit` or paper-only green claims without a cryptographic `.obs.jsonl` log).
//!    `./devloop.sh` statically audits every call site of `TrustedAdmission::granted_by_user` against
//!    an explicit allowlist, and any active admission forces `report.clean = false`.
//! 2. Numbered assumptions (`A1..` Artifact/Command correspondence, `M1..` Modality/Model scope,
//!    `H1..` Human/Exogenous boundary, `T1..` Trusted admission bypass) with `†` markers on
//!    agent-exploitable assumptions (modeled on `rattle/x86-model/CLAIM.md`).

use crate::ir::escape_str;

/// Category of an explicit kernel-check bypass or unverified admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdmissionKind {
    /// `--allow-spec-edit` bypassed pin lock verification.
    SpecEditBypass,
    /// `--allow-spec-edit` bypassed `--git-base <rev>` read-only trust anchor drift.
    GitAnchorBypass,
    /// `outcome=green` claim accepted on paper without a cryptographically bound `.obs.jsonl` record.
    UnloggedPaperGreen,
    /// Explicit `allow "<term>" because "..."` jargon firewall exemption.
    JargonExemption,
}

impl AdmissionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SpecEditBypass => "SPEC_EDIT_BYPASS",
            Self::GitAnchorBypass => "GIT_ANCHOR_BYPASS",
            Self::UnloggedPaperGreen => "UNLOGGED_PAPER_GREEN",
            Self::JargonExemption => "JARGON_EXEMPTION",
        }
    }

    pub fn is_agent_exploitable(self) -> bool {
        matches!(
            self,
            Self::SpecEditBypass | Self::GitAnchorBypass | Self::UnloggedPaperGreen
        )
    }
}

/// Single-point capability record marking every trust bypass admitted into a verdict.
///
/// The private `_sealed` field makes it impossible to construct outside `granted_by_user`.
/// `./devloop.sh` statically enforces the exact allowlist of `TrustedAdmission::granted_by_user` call sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAdmission {
    pub kind: AdmissionKind,
    pub target: String,
    pub rationale: String,
    _sealed: (),
}

impl TrustedAdmission {
    /// Single audited constructor for any trust bypass.
    /// Every call site MUST be registered in `./devloop.sh`'s allowlist.
    pub fn granted_by_user(kind: AdmissionKind, target: String, rationale: String) -> Self {
        Self {
            kind,
            target,
            rationale,
            _sealed: (),
        }
    }
}

/// Prefix group in the numbered exogenous assumption ledger (`x86-CLAIM.md` style).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssumptionGroup {
    /// `A`: Artifact, command, or external instrument semantic correspondence.
    ArtifactOrCommand,
    /// `M`: Modality, model scope, or bounded observation scope.
    ModalityOrModel,
    /// `H`: Human/exogenous boundary (`source`, uncommitted `tobe`, open `vague`/`sorry`).
    HumanBoundary,
    /// `T`: Explicit trust admission / bypass (`--allow-spec-edit`, paper-only green).
    TrustedAdmission,
}

impl AssumptionGroup {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::ArtifactOrCommand => "A",
            Self::ModalityOrModel => "M",
            Self::HumanBoundary => "H",
            Self::TrustedAdmission => "T",
        }
    }
}

/// Calibration grade of an exogenous assumption (modeled on `rattle/x86-model/CLAIM.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceCalibration {
    /// Verified mechanically by the zero-I/O kernel or cryptographic hash check.
    MachineChecked,
    /// Calibrated empirically via test execution, sampling, or clean-compiling mutation witnessing.
    Measured,
    /// Relies on manual human review or unverified external correspondence.
    Manual,
}

impl EvidenceCalibration {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MachineChecked => "machine-checked",
            Self::Measured => "measured",
            Self::Manual => "manual",
        }
    }
}

/// One numbered exogenous assumption in the `verdict.axioms` ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberedAssumption {
    pub id: String,
    pub group: AssumptionGroup,
    pub category: &'static str,
    pub entity: String,
    pub summary: String,
    pub evidence_basis: String,
    pub calibration: EvidenceCalibration,
    pub affected_relations: Vec<String>,
    pub breakable_by: String,
    /// `true` renders a `†` marker: an autonomous agent could exploit this assumption to produce a false green.
    pub agent_exploitable: bool,
}

impl NumberedAssumption {
    pub fn display_id(&self) -> String {
        if self.agent_exploitable {
            format!("{}†", self.id)
        } else {
            self.id.clone()
        }
    }
}

/// Deterministic `.verdict.axioms` payload emitted by `praxis-core` and `praxis --verdict-axioms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictAxioms {
    pub kernel_version: &'static str,
    pub kernel_build_id: &'static str,
    pub kernel_checked: bool,
    pub clean: bool,
    pub pin_status: String,
    pub git_base_status: String,
    pub obs_log_status: String,
    pub trusted_admissions: Vec<TrustedAdmission>,
    pub assumptions: Vec<NumberedAssumption>,
}

/// Deterministic human-auditable `.verdict.axioms` file format.
pub fn format_verdict_axioms(va: &VerdictAxioms) -> String {
    let mut lines = Vec::new();
    lines.push("# praxis-verdict-axioms v1".to_string());
    lines.push(format!("kernel_version: {}", va.kernel_version));
    lines.push(format!("kernel_build_id: {}", va.kernel_build_id));
    lines.push(format!("kernel_checked: {}", va.kernel_checked));
    lines.push(format!("clean: {}", va.clean));
    lines.push(format!("pin_status: {}", va.pin_status));
    if !va.git_base_status.is_empty() && va.git_base_status != "not_checked" {
        lines.push(format!("git_base_status: {}", va.git_base_status));
    }
    lines.push(format!("obs_log_status: {}", va.obs_log_status));
    lines.push(format!(
        "trusted_admissions_count: {}",
        va.trusted_admissions.len()
    ));
    lines.push(format!("assumptions_count: {}", va.assumptions.len()));

    if !va.trusted_admissions.is_empty() {
        lines.push(String::new());
        lines.push("[trusted_admissions]".to_string());
        for (idx, ta) in va.trusted_admissions.iter().enumerate() {
            let dagger = if ta.kind.is_agent_exploitable() {
                "†"
            } else {
                ""
            };
            lines.push(format!(
                "- TA{}{} [{}] target={} | rationale={}",
                idx + 1,
                dagger,
                ta.kind.as_str(),
                ta.target,
                ta.rationale
            ));
        }
    }

    lines.push(String::new());
    lines.push("[numbered_assumptions]".to_string());
    if va.assumptions.is_empty() {
        lines.push("- (none)".to_string());
    } else {
        for a in &va.assumptions {
            let rels = if a.affected_relations.is_empty() {
                "*".to_string()
            } else {
                a.affected_relations.join(",")
            };
            lines.push(format!(
                "- {} [{}|{}] entity={} | summary={} | basis={} | affected=[{}] | breakable_by={}",
                a.display_id(),
                a.category,
                a.calibration.as_str(),
                a.entity,
                a.summary,
                a.evidence_basis,
                rels,
                a.breakable_by
            ));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Deterministic JSON serialization of `VerdictAxioms`.
pub fn verdict_axioms_to_json(va: &VerdictAxioms) -> String {
    let tas: Vec<String> = va
        .trusted_admissions
        .iter()
        .map(|ta| {
            format!(
                "{{\"kind\":\"{}\",\"target\":\"{}\",\"rationale\":\"{}\",\"agent_exploitable\":{}}}",
                escape_str(ta.kind.as_str()),
                escape_str(&ta.target),
                escape_str(&ta.rationale),
                ta.kind.is_agent_exploitable()
            )
        })
        .collect();
    let assumps: Vec<String> = va
        .assumptions
        .iter()
        .map(|a| {
            let rels: Vec<String> = a
                .affected_relations
                .iter()
                .map(|r| format!("\"{}\"", escape_str(r)))
                .collect();
            format!(
                "{{\"id\":\"{}\",\"display_id\":\"{}\",\"category\":\"{}\",\"calibration\":\"{}\",\"entity\":\"{}\",\"summary\":\"{}\",\"evidence_basis\":\"{}\",\"affected_relations\":[{}],\"breakable_by\":\"{}\",\"agent_exploitable\":{}}}",
                escape_str(&a.id),
                escape_str(&a.display_id()),
                escape_str(a.category),
                escape_str(a.calibration.as_str()),
                escape_str(&a.entity),
                escape_str(&a.summary),
                escape_str(&a.evidence_basis),
                rels.join(","),
                escape_str(&a.breakable_by),
                a.agent_exploitable
            )
        })
        .collect();
    let git_part = if va.git_base_status.is_empty() || va.git_base_status == "not_checked" {
        String::new()
    } else {
        format!(",\"git_base_status\":\"{}\"", escape_str(&va.git_base_status))
    };
    format!(
        "{{\"kernel_version\":\"{}\",\"kernel_build_id\":\"{}\",\"kernel_checked\":{},\"clean\":{},\"pin_status\":\"{}\"{},\"obs_log_status\":\"{}\",\"trusted_admissions\":[{}],\"assumptions\":[{}]}}",
        escape_str(va.kernel_version),
        escape_str(va.kernel_build_id),
        va.kernel_checked,
        va.clean,
        escape_str(&va.pin_status),
        git_part,
        escape_str(&va.obs_log_status),
        tas.join(","),
        assumps.join(",")
    )
}
