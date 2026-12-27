#![forbid(unsafe_code)]
//! PX 0.5 minimal pure-Rust kernel (zero external dependencies).
//!
//! Grounded in `docs/THEORY.md` (Practice, Historicity, Human Mode of Existence):
//! - `ir`: typed values, exact rationals, worlds, uses, provenance events, and P1-P6 practice IR
//! - `parser`: single unified PX 0.5 grammar (strict superset of PX 0.4)
//! - `history`: SHA-256 content-addressed provenance DAG, circularity guard, human commit boundary
//! - `eval`: 4-state evaluation (`UNSUPPORTED` / `CONFLICT` + MUS/MCS / `READY` / `BREAKDOWN`) + sensitivity
//! - `inquire`: unified Equivalence Class Determination (exact minimax, EC2, batch minimal cover)
//! - `praxis`: P1-P6 verifier (modality lattice, seen-green gate, historicity reread/broke, jargon firewall, axioms)
//! - `pin`: AEL-inspired SHA-256 read-only spec & artifact anti-tamper lock (exit code 3)
//! - `render`: P6 outbound deformalized human handback / circumspection layer
//! - `runner`: thin declarative observation & tamper-evident replay bridge

pub mod eval;
pub mod history;
pub mod inquire;
pub mod ir;
pub mod parser;
pub mod pin;
pub mod praxis;
pub mod render;
pub mod runner;

use crate::history::ResolvedHistory;
use crate::ir::Program;
use crate::praxis::PraxisReport;
use std::path::Path;

/// Parse and resolve provenance history of a PX document into `(Program, ResolvedHistory)`.
pub fn load(source: &str) -> Result<(Program, ResolvedHistory), String> {
    let prog = parser::parse_program(source)?;
    let hist = history::resolve_history(&prog)?;
    Ok((prog, hist))
}

/// Parse, resolve history, and run full PX 0.5 P1-P6 deterministic verification.
pub fn load_and_verify(
    source: &str,
    base_dir: Option<&Path>,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let (prog, hist) = load(source)?;
    let report = praxis::verify_praxis(&prog, &hist, base_dir);
    Ok((prog, hist, report))
}
