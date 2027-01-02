//! Unified immutable Intermediate Representation (IR) for PX 0.5.
//!
//! Preserves 100% of PX 0.4 situated worlds, uses, and append-only provenance events,
//! while supporting the P1-P6 practice-first primitives derived in `docs/THEORY.md`
//! plus Rattle/AnTT + SSoT hardening fields:
//! - P1: `tobe` (no `done`), `relation` (mandatory `cancel`, `under`, optional `source`,
//!       `depends`, `determinacy`), `allow`
//! - P2: `subject` (instrument kind + command/artifact), `situation` (and families),
//!       `Modality` strength lattice, `Outcome`, `Claim` with `seen_green` gate and
//!       cryptographic `obs_hash` binding
//! - P3: `TobeChange` (re-reading trigger), `BrokeEvent` (practical breakdown feedback),
//!       unified monotonic `timeline_seq` across all historical events
//! - P6: `AskItem` (explicit human decision handback), `DecisionEvent` (human sign-off)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Exact reduced rational number (`den > 0`, `gcd(|num|, den) == 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rational {
    pub num: i128,
    pub den: i128,
}

impl Rational {
    pub fn from_int(n: i128) -> Self {
        Self { num: n, den: 1 }
    }

    pub fn new(num: i128, den: i128) -> Result<Self, String> {
        if den == 0 {
            return Err("rational denominator cannot be zero".to_string());
        }
        let (mut n, mut d) = if den < 0 {
            let nn = num
                .checked_neg()
                .ok_or_else(|| "rational numerator overflow".to_string())?;
            let nd = den
                .checked_neg()
                .ok_or_else(|| "rational denominator overflow".to_string())?;
            (nn, nd)
        } else {
            (num, den)
        };
        if n == 0 {
            return Ok(Self { num: 0, den: 1 });
        }
        let g = gcd(n.unsigned_abs(), d.unsigned_abs()) as i128;
        n /= g;
        d /= g;
        Ok(Self { num: n, den: d })
    }

    pub fn parse_decimal(s: &str) -> Result<Self, String> {
        let (neg, body) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let Some((whole, frac)) = body.split_once('.') else {
            return Err(format!("invalid decimal: {s}"));
        };
        if whole.is_empty() || frac.is_empty() || frac.len() > 18 {
            return Err(format!("invalid decimal: {s}"));
        }
        if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid decimal: {s}"));
        }
        let scale = 10_i128.pow(frac.len() as u32);
        let w: i128 = whole.parse().map_err(|_| format!("invalid integer in {s}"))?;
        let f: i128 = frac.parse().map_err(|_| format!("invalid fraction in {s}"))?;
        let mag = w
            .checked_mul(scale)
            .and_then(|v| v.checked_add(f))
            .ok_or_else(|| format!("decimal overflow: {s}"))?;
        Self::new(if neg { -mag } else { mag }, scale)
    }

    /// Parse an exact integer, decimal, or scientific-notation string (e.g. `"1e-5"`, `"2.5E-4"`,
    /// `"0.0001"`, `"0"`) into an exact reduced `Rational` without floating-point rounding.
    pub fn parse_scientific_decimal(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty numeric tolerance".to_string());
        }
        let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix('+') {
            (false, r)
        } else {
            (false, trimmed)
        };
        let (mantissa, exp10): (&str, i32) = match rest.find(['e', 'E']) {
            Some(pos) => {
                let m = &rest[..pos];
                let e_str = &rest[pos + 1..];
                if e_str.is_empty() {
                    return Err(format!("missing exponent in '{s}'"));
                }
                let e: i32 = e_str
                    .parse()
                    .map_err(|_| format!("invalid exponent in '{s}'"))?;
                if !(-30..=30).contains(&e) {
                    return Err(format!("exponent out of supported range [-30, 30] in '{s}'"));
                }
                (m, e)
            }
            None => (rest, 0),
        };
        let (whole, frac) = match mantissa.split_once('.') {
            Some((w, f)) => (w, f),
            None => (mantissa, ""),
        };
        if whole.is_empty() && frac.is_empty() {
            return Err(format!("invalid numeric value '{s}'"));
        }
        if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid numeric digits in '{s}'"));
        }
        let mut digits = String::with_capacity(whole.len() + frac.len());
        digits.push_str(whole);
        digits.push_str(frac);
        let trimmed_digits = digits.trim_start_matches('0');
        if trimmed_digits.is_empty() {
            return Ok(Self { num: 0, den: 1 });
        }
        if trimmed_digits.len() > 30 {
            return Err(format!("numeric precision overflow in '{s}'"));
        }
        let mut mag: i128 = trimmed_digits
            .parse()
            .map_err(|_| format!("numeric overflow in '{s}'"))?;
        let mut net_exp: i32 = exp10 - (frac.len() as i32);
        // Strip trailing zeros to keep numerator/denominator compact before scaling.
        while net_exp < 0 && mag % 10 == 0 {
            mag /= 10;
            net_exp += 1;
        }
        if net_exp >= 0 {
            let mut num = mag;
            for _ in 0..net_exp {
                num = num
                    .checked_mul(10)
                    .ok_or_else(|| format!("numeric scale overflow in '{s}'"))?;
            }
            Self::new(if neg { -num } else { num }, 1)
        } else {
            let mut den: i128 = 1;
            for _ in 0..(-net_exp) {
                den = den
                    .checked_mul(10)
                    .ok_or_else(|| format!("numeric denominator overflow in '{s}'"))?;
            }
            Self::new(if neg { -mag } else { mag }, den)
        }
    }

    pub fn is_positive(self) -> bool {
        self.num > 0
    }

    pub fn to_f64(self) -> f64 {
        (self.num as f64) / (self.den as f64)
    }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

impl Ord for Rational {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.num * other.den).cmp(&(other.num * self.den))
    }
}

impl PartialOrd for Rational {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Rational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

/// Typed scalar value in PX.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    Bool(bool),
    Num(Rational),
    Str(String),
    Sym(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Num(r) => write!(f, "{r}"),
            Value::Str(s) => write!(f, "\"{}\"", escape_str(s)),
            Value::Sym(s) => write!(f, "{s}"),
        }
    }
}

pub fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub type AttrMap = BTreeMap<String, Value>;

/// One finite candidate world/rule/interpretation in the situated space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    pub id: String,
    pub weight: Rational,
    pub attrs: AttrMap,
}

impl World {
    pub fn get(&self, attr: &str) -> Option<Value> {
        if attr == "_world" {
            Some(Value::Sym(self.id.clone()))
        } else {
            self.attrs.get(attr).cloned()
        }
    }
}

/// A practical use declaring what attributes matter (`ask`), which probes may be
/// queried on breakdown (`probes`), and what receiver capabilities are required (`needs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseSpec {
    pub name: String,
    pub ask: Vec<String>,
    pub probes: Option<Vec<String>>,
    pub needs: Vec<String>,
}

/// Append-only history event kind (PX 0.4 + PX 0.5 retraction/commit integration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    Observe {
        attr: String,
        value: Value,
        source: Option<String>,
    },
    Derive {
        parents: Vec<String>,
        assuming: Vec<String>,
        attr: String,
        value: Value,
        note: Option<String>,
    },
    Retract {
        target: String,
        reason: Option<String>,
    },
    /// Explicit human practical sign-off. Never synthesized or inferred by the kernel.
    Commit {
        actor: String,
        use_name: String,
        note: Option<String>,
    },
}

/// Single immutable entry in the history log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: String,
    pub seq: usize,
    pub timeline_seq: usize,
    pub line: usize,
    pub kind: EventKind,
}

// ============================================================================
// PX 0.5 Practice, Historicity, Modality & Human Handback Primitives (P1-P6)
// ============================================================================

/// P1: Ongoing human "to be" — what the activity is becoming.
/// By design, `Tobe` has NO `done` field or syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tobe {
    pub id: String,
    pub text: String,
    pub by: Option<String>,
    pub line: usize,
    pub timeline_seq: usize,
}

/// P3: Explicit human change to a `tobe`, triggering re-reading of subordinate relations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TobeChange {
    pub id: String,
    pub tobe_id: String,
    pub new_text: String,
    pub because: String,
    pub by: Option<String>,
    pub line: usize,
    pub timeline_seq: usize,
}

/// SSoT-inspired 4-state specification determinacy for a relation.
///
/// Crucially distinguishes intentional implementation freedom (`impl_defined`) and
/// genuine environmental/runtime nondeterminism (`nondeterministic`) from unresolved
/// specification ambiguity (`vague`, which MUST be decided by a human before entering `VerifiedHeld`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Determinacy {
    /// Uniquely specified practical boundary (default).
    #[default]
    Determined,
    /// Deliberately left to implementation choice within the stated boundary.
    ImplDefined,
    /// Genuinely varies at runtime across legal executions.
    Nondeterministic,
    /// Ambiguous specification awaiting explicit human decision (`ask` + `decide`).
    Vague,
}

impl Determinacy {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "determined" => Some(Self::Determined),
            "impl_defined" => Some(Self::ImplDefined),
            "nondeterministic" => Some(Self::Nondeterministic),
            "vague" => Some(Self::Vague),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Determined => "determined",
            Self::ImplDefined => "impl_defined",
            Self::Nondeterministic => "nondeterministic",
            Self::Vague => "vague",
        }
    }

    pub fn human_label_zh(self) -> &'static str {
        match self {
            Self::Determined => "边界明确",
            Self::ImplDefined => "允许实现方自定细节",
            Self::Nondeterministic => "允许运行期合法波动",
            Self::Vague => "表述尚模糊，待委托人拍板定界",
        }
    }
}

/// Architectural weight tier of a relation (`core` domain invariant vs. `task` stage contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ContractTier {
    #[default]
    Core,
    Task,
}

impl ContractTier {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "core" => Some(Self::Core),
            "task" => Some(Self::Task),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Task => "task",
        }
    }
}

/// Lifecycle status of a relation (`active` or `retired`; only `tier = task` may be retired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ContractStatus {
    #[default]
    Active,
    Retired,
}

impl ContractStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }
}

/// P1: Uncancellable practical relation anchored to a `tobe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relation {
    pub id: String,
    pub statement: String,
    pub under: String,
    pub cancel: String,
    pub source: Option<String>,
    pub author: Option<String>,
    pub use_name: Option<String>,
    pub depends: Vec<String>,
    pub determinacy: Determinacy,
    pub tier: ContractTier,
    pub status: ContractStatus,
    pub rejected_alternatives: Vec<String>,
    pub line: usize,
}

/// P6: Explicit jargon exemption with rationale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowTerm {
    pub term: String,
    pub because: String,
    pub line: usize,
}

/// P2: Kind of external verification/observation instrument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectKind {
    /// Formal proof assistant (e.g., Lean 4 kernel). Max modality: Necessary.
    Proof,
    /// Structural/architectural model checker (e.g., SSoT). Max modality: Model.
    Model,
    /// Property-based / universal family checker. Max modality: General.
    Property,
    /// Static boundary/lint/readonly checker (e.g., AEL). Max modality: General.
    Static,
    /// Concrete example tests. Max modality: Cases (General only over non-empty family).
    Cases,
    /// Quantitative telemetry/benchmark observation. Max modality: Measured.
    Measured,
    /// Recorded real-world trace replay. Max modality: Cases (General only over non-empty family).
    Replay,
}

impl SubjectKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "proof" => Some(Self::Proof),
            "model" => Some(Self::Model),
            "property" => Some(Self::Property),
            "static" => Some(Self::Static),
            "cases" => Some(Self::Cases),
            "measured" => Some(Self::Measured),
            "replay" => Some(Self::Replay),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proof => "proof",
            Self::Model => "model",
            Self::Property => "property",
            Self::Static => "static",
            Self::Cases => "cases",
            Self::Measured => "measured",
            Self::Replay => "replay",
        }
    }
}

/// Target execution hardware class declared by a `subject` (`device = ...`).
/// Default (`Any`) preserves 100% backward compatibility with legacy contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum DeviceTarget {
    #[default]
    Any,
    Cpu,
    Gpu,
    Cuda,
    Rocm,
    Mps,
}

impl DeviceTarget {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "any" => Some(Self::Any),
            "cpu" => Some(Self::Cpu),
            "gpu" => Some(Self::Gpu),
            "cuda" => Some(Self::Cuda),
            "rocm" => Some(Self::Rocm),
            "mps" => Some(Self::Mps),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Cpu => "cpu",
            Self::Gpu => "gpu",
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
            Self::Mps => "mps",
        }
    }

    pub fn human_label_zh(self) -> &'static str {
        match self {
            Self::Any => "任意设备（CPU 或 GPU 均可）",
            Self::Cpu => "CPU 实机环境",
            Self::Gpu => "真实 GPU 加速卡（严禁 CPU 冒充）",
            Self::Cuda => "真实 NVIDIA CUDA 显卡（严禁 CPU 冒充）",
            Self::Rocm => "真实 AMD ROCm 显卡（严禁 CPU 冒充）",
            Self::Mps => "真实 Apple Metal/MPS 显卡（严禁 CPU 冒充）",
        }
    }

    pub fn is_gpu(self) -> bool {
        matches!(self, Self::Gpu | Self::Cuda | Self::Rocm | Self::Mps)
    }

    /// Strict fail-closed device match against an observation's `observed_device` string.
    /// A GPU/CUDA/ROCm/MPS requirement NEVER passes on `"cpu"` or empty/unknown device.
    pub fn matches_observed(self, observed: &str) -> bool {
        let norm = observed.trim().to_ascii_lowercase();
        match self {
            Self::Any => true,
            Self::Cpu => norm == "cpu",
            Self::Gpu => matches!(
                norm.as_str(),
                "gpu" | "cuda" | "rocm" | "mps" | "metal" | "vulkan"
            ),
            Self::Cuda => norm == "cuda",
            Self::Rocm => norm == "rocm",
            Self::Mps => norm == "mps" || norm == "metal",
        }
    }
}

/// Cross-machine deterministic step fuel counter (AnTT-style `E/K` budget).
/// Prevents combinatorial blowups or adversarial deep graphs from stalling verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepBudget {
    pub limit: usize,
    pub used: usize,
}

impl StepBudget {
    pub fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    pub fn unlimited() -> Self {
        Self {
            limit: usize::MAX,
            used: 0,
        }
    }

    pub fn tick(&mut self, cost: usize) -> Result<(), String> {
        self.used = self.used.saturating_add(cost);
        if self.used > self.limit {
            Err(format!(
                "E_STEP_LIMIT_EXCEEDED: deterministic step budget exhausted ({} > {})",
                self.used, self.limit
            ))
        } else {
            Ok(())
        }
    }
}

/// P2/Gap 5: Declarative external observation or formal instrument handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub id: String,
    pub kind: SubjectKind,
    pub run: Option<String>,
    pub instrument: Option<String>,
    pub artifact: Option<String>,
    pub scope: Vec<String>,
    /// Optional fine-grained code anchors (`<rel_path>::@px-label:<name>` or `<rel_path>::<kind> <ident>`).
    pub anchors: Vec<String>,
    pub probe_fail: Option<String>,
    pub green: Option<String>,
    pub red: Option<String>,
    pub unreadable: Option<String>,
    pub note: Option<String>,
    /// Optional target execution device (`any` default; `gpu`/`cuda`/`rocm`/`mps` blocks CPU downgrades).
    pub device: Option<DeviceTarget>,
    /// Optional upper bound on maximum absolute numerical error (exact scientific decimal).
    pub max_abs_err: Option<String>,
    /// Optional upper bound on maximum relative numerical error (exact scientific decimal).
    pub max_rel_err: Option<String>,
    /// When true, any observed `NaN` or `Inf` count triggers `E_NUMERICAL_NAN_INF`.
    pub forbid_nan: bool,
    /// When true, any observed OOM/stack-overflow abort triggers `E_RESOURCE_OOM_ABORT`.
    pub forbid_oom: bool,
    /// When >= 2, requires verified repeatability (`determinism_ok == Some(true)`).
    pub deterministic_runs: Option<usize>,
    pub line: usize,
}

/// P2: Concrete situation or member of a situation family (`each` / `family`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Situation {
    pub id: String,
    pub description: String,
    pub setup: Option<String>,
    pub family: Option<String>,
    pub rev: Option<String>,
    pub expected: Option<Outcome>,
    pub line: usize,
}

/// P2: Evidential modality lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Modality {
    Sorry,
    Unchanged,
    Measured,
    Cases,
    General,
    Model,
    Necessary,
}

impl Modality {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "necessary" => Some(Self::Necessary),
            "model" => Some(Self::Model),
            "general" => Some(Self::General),
            "cases" => Some(Self::Cases),
            "measured" => Some(Self::Measured),
            "unchanged" => Some(Self::Unchanged),
            "sorry" => Some(Self::Sorry),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Necessary => "necessary",
            Self::Model => "model",
            Self::General => "general",
            Self::Cases => "cases",
            Self::Measured => "measured",
            Self::Unchanged => "unchanged",
            Self::Sorry => "sorry",
        }
    }

    /// Plain activity-language rendering for human handback (zero formal jargon).
    pub fn human_label_zh(self) -> &'static str {
        match self {
            Self::Necessary => "经严格逻辑证明在规则下必然保住",
            Self::Model => "在已建结构模型范围内核验保住",
            Self::General => "在已覆盖的同类情形范围内普遍保住",
            Self::Cases => "仅在试过的具体情形下保住",
            Self::Measured => "仅在实测条件下观测到保住",
            Self::Unchanged => "仅对比前后未观察到退化",
            Self::Sorry => "尚未核验（留白）",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Sorry => 0,
            Self::Unchanged => 1,
            Self::Measured => 2,
            Self::Cases => 2,
            Self::General => 3,
            Self::Model => 4,
            Self::Necessary => 5,
        }
    }
}

/// P2: Raw observation outcome from an instrument or command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    Green,
    Red,
    Unreadable,
}

impl Outcome {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "green" => Some(Self::Green),
            "red" => Some(Self::Red),
            "unreadable" => Some(Self::Unreadable),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Red => "red",
            Self::Unreadable => "unreadable",
        }
    }
}

/// P2: Epistemic verdict asserted by a claim about a relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerdict {
    /// Relation holds within the declared modality.
    Holds,
    /// Guard/boundary flips cleanly between baseline (green) and violation (red).
    Flips,
    /// Variation produced no adverse effect on the relation.
    NoEffect,
    /// Evidence directly refutes the relation.
    Violated,
    /// Explicitly unverified gap (Lean `sorry`).
    Sorry,
    /// Unbound prose / open hole awaiting grounding.
    Hole,
}

impl ClaimVerdict {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "holds" => Some(Self::Holds),
            "flips" => Some(Self::Flips),
            "noeffect" => Some(Self::NoEffect),
            "violated" => Some(Self::Violated),
            "sorry" => Some(Self::Sorry),
            "hole" => Some(Self::Hole),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Holds => "holds",
            Self::Flips => "flips",
            Self::NoEffect => "noeffect",
            Self::Violated => "violated",
            Self::Sorry => "sorry",
            Self::Hole => "hole",
        }
    }

    pub fn is_supporting(self) -> bool {
        matches!(self, Self::Holds | Self::Flips | Self::NoEffect)
    }
}

/// P2: Evidential claim linking a relation to an instrument/situation/use with explicit modality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub id: String,
    pub timeline_seq: usize,
    pub line: usize,
    pub relation: String,
    pub modality: Modality,
    pub verdict: ClaimVerdict,
    pub subject: Option<String>,
    pub situation: Option<String>,
    pub family: Option<String>,
    pub outcome: Option<Outcome>,
    pub rev: Option<String>,
    pub seen_green: Option<String>,
    pub seen_red: Option<String>,
    pub obs_hash: Option<String>,
    pub detail: Option<String>,
    pub use_name: Option<String>,
}

/// P3: Practical breakdown feedback written back into history when a relation breaks in reality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokeEvent {
    pub id: String,
    pub timeline_seq: usize,
    pub line: usize,
    pub relation: String,
    pub description: String,
    pub by: Option<String>,
    pub at: Option<String>,
}

/// P6: Explicit human-decision point (`leaping-ahead`, never silently decided by AI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskItem {
    pub id: String,
    pub timeline_seq: usize,
    pub line: usize,
    pub question: String,
    pub under: Option<String>,
    pub relation: Option<String>,
    pub options: Option<String>,
    pub why: Option<String>,
}

/// P6: Explicit human decision answering an `AskItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionEvent {
    pub id: String,
    pub timeline_seq: usize,
    pub line: usize,
    pub ask_id: String,
    pub by: String,
    pub decision: String,
    /// Optional rejected alternatives recorded alongside the human decision.
    pub rejected_alternatives: Vec<String>,
}

/// Optional architectural boundary rule enforced by `praxis vet` and locked in `.pins` / `--git-base`.
/// Example: `forbids f_kernel_io "内核禁止依赖 CLI" { from="crates/praxis-kernel/**", to="src/**" }`
/// Optional `allow_type_imports = true` permits explicit TypeScript `import type` / `export type`
/// references across the boundary while still blocking runtime value imports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbidRule {
    pub id: String,
    pub reason: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub allow_type_imports: bool,
    pub line: usize,
}

/// Audited multi-PR refactoring window declaring temporarily permitted relation/spec edits.
/// Pinned in `.pins` and surfaced in `axioms`, `explain`, `handback`, and `review`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeWindow {
    pub id: String,
    pub reason: String,
    pub allows: Vec<String>,
    pub expires: String,
    pub by: Option<String>,
    pub line: usize,
}

/// Modular specification import: `import ".praxis/auth.px"`.
/// Resolved iteratively with Fail-Closed cycle, traversal, missing-file, and duplicate-ID checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDecl {
    pub path: String,
    pub line: usize,
}

/// Human-pinned domain glossary respected by `--strict-jargon` and `The Net`.
/// Cryptographically locked in `.pins` and `--git-base` so agents cannot silently exempt jargon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlossaryDecl {
    pub id: Option<String>,
    pub allow: Vec<String>,
    pub because: Option<String>,
    pub by: Option<String>,
    pub line: usize,
}

/// Complete parsed PX 0.5 program (strict superset of PX 0.4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Program {
    // PX 0.4 situated worlds, uses, and provenance events
    pub have: BTreeSet<String>,
    pub probe_costs: BTreeMap<String, Rational>,
    pub worlds: Vec<World>,
    pub uses: Vec<UseSpec>,
    pub events: Vec<Event>,

    // PX 0.5 practice, historicity, modality, and handback layer
    pub tobes: Vec<Tobe>,
    pub tobe_changes: Vec<TobeChange>,
    pub relations: Vec<Relation>,
    pub allows: Vec<AllowTerm>,
    pub glossaries: Vec<GlossaryDecl>,
    pub subjects: Vec<Subject>,
    pub situations: Vec<Situation>,
    pub claims: Vec<Claim>,
    pub brokes: Vec<BrokeEvent>,
    pub asks: Vec<AskItem>,
    pub decisions: Vec<DecisionEvent>,
    pub forbids: Vec<ForbidRule>,
    pub changes: Vec<ChangeWindow>,
    pub imports: Vec<ImportDecl>,
}

impl Program {
    pub fn world_index(&self, id: &str) -> Option<usize> {
        self.worlds.iter().position(|w| w.id == id)
    }

    pub fn use_spec(&self, name: &str) -> Option<&UseSpec> {
        self.uses.iter().find(|u| u.name == name)
    }

    pub fn tobe(&self, id: &str) -> Option<&Tobe> {
        self.tobes.iter().find(|t| t.id == id)
    }

    pub fn relation(&self, id: &str) -> Option<&Relation> {
        self.relations.iter().find(|r| r.id == id)
    }

    pub fn subject(&self, id: &str) -> Option<&Subject> {
        self.subjects.iter().find(|s| s.id == id)
    }

    pub fn situation(&self, id: &str) -> Option<&Situation> {
        self.situations.iter().find(|s| s.id == id)
    }

    pub fn claim(&self, id: &str) -> Option<&Claim> {
        self.claims.iter().find(|c| c.id == id)
    }

    pub fn ask(&self, id: &str) -> Option<&AskItem> {
        self.asks.iter().find(|a| a.id == id)
    }

    /// True if the file uses any PX 0.5 practice-layer statement.
    pub fn has_practice_layer(&self) -> bool {
        !self.tobes.is_empty()
            || !self.tobe_changes.is_empty()
            || !self.relations.is_empty()
            || !self.subjects.is_empty()
            || !self.situations.is_empty()
            || !self.claims.is_empty()
            || !self.brokes.is_empty()
            || !self.asks.is_empty()
            || !self.decisions.is_empty()
    }

    pub fn probe_cost(&self, attr: &str) -> f64 {
        self.probe_costs
            .get(attr)
            .map(|r| r.to_f64())
            .unwrap_or(1.0)
    }

    pub fn default_probes(&self) -> Vec<String> {
        let mut attrs = BTreeSet::new();
        for w in &self.worlds {
            for k in w.attrs.keys() {
                attrs.insert(k.clone());
            }
        }
        attrs.into_iter().collect()
    }

    pub fn probes_for(&self, u: &UseSpec) -> Vec<String> {
        match &u.probes {
            Some(list) => list.clone(),
            None => self.default_probes(),
        }
    }
}
