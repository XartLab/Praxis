#![forbid(unsafe_code)]
//! PX 0.4 minimal pure-Rust kernel.
//!
//! Four orthogonal modules over a single immutable IR:
//! - `ir`: typed values, exact rationals, worlds, uses, append-only events
//! - `parser`: single unified PX 0.4 grammar
//! - `history`: SHA-256 content-addressed provenance DAG, circularity guard, K2 commit boundary
//! - `eval`: 4-state evaluation (`UNSUPPORTED` / `CONFLICT` + MUS/MCS / `READY` / `BREAKDOWN`) + sensitivity
//! - `inquire`: unified Equivalence Class Determination (exact minimax, EC2, batch minimal cover)

pub mod eval;
pub mod history;
pub mod inquire;
pub mod ir;
pub mod parser;

use crate::history::ResolvedHistory;
use crate::ir::Program;

/// Parse and validate a PX 0.4 document into `(Program, ResolvedHistory)`.
pub fn load(source: &str) -> Result<(Program, ResolvedHistory), String> {
    let prog = parser::parse_program(source)?;
    let hist = history::resolve_history(&prog)?;
    Ok((prog, hist))
}
