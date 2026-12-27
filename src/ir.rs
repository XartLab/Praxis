//! Unified immutable Intermediate Representation (IR) for PX 0.4.
//!
//! Zero domain hardcoding: every concrete case (Grasp323, TDX, multi-source conflicts,
//! circular derivations) compiles into this single typed model.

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
        let (mut n, mut d) = if den < 0 { (-num, -den) } else { (num, den) };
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

/// Typed scalar value in PX 0.4.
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

/// Append-only history event kind.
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
    pub line: usize,
    pub kind: EventKind,
}

/// Complete parsed PX 0.4 program.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Program {
    pub have: BTreeSet<String>,
    pub probe_costs: BTreeMap<String, Rational>,
    pub worlds: Vec<World>,
    pub uses: Vec<UseSpec>,
    pub events: Vec<Event>,
}

impl Program {
    pub fn world_index(&self, id: &str) -> Option<usize> {
        self.worlds.iter().position(|w| w.id == id)
    }

    pub fn use_spec(&self, name: &str) -> Option<&UseSpec> {
        self.uses.iter().find(|u| u.name == name)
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
