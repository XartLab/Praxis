#![forbid(unsafe_code)]
//! `praxis-kernel`: Minimal zero-I/O, zero-external-dependency trusted computing base (TCB)
//! for Praxis (`PX 0.5`).
//!
//! Compile-time and `./devloop.sh` enforced invariants:
//! - `#![forbid(unsafe_code)]`
//! - ZERO external third-party crates
//! - ZERO `std::fs`, `std::process`, or `std::net` imports anywhere in this crate
//! - Contains ONLY the soundness verification core required by `praxis-core` (non-TCB linters,
//!   HTML renderers, mutators, diffing, and onboarding live in `crates/praxis-tools`)
//! - `PRAXIS_KERNEL_BUILD_ID` hashes strictly `crates/praxis-kernel/src/**/*.rs`

pub mod anchor_core;
pub mod eval;
pub mod gate;
pub mod guards;
pub mod history;
pub mod inquire;
pub mod ir;
pub mod module;
pub mod obs;
pub mod parser;
pub mod pin;
pub mod praxis;
pub mod scale;
pub mod trust;

/// Compile-time deterministic SHA-256 fingerprint over strictly the minimal TCB
/// (`crates/praxis-kernel/src/**/*.rs`). Analogous to AnTT's ELF `NT_GNU_BUILD_ID`.
pub const PRAXIS_KERNEL_BUILD_ID: &str = env!("PRAXIS_KERNEL_BUILD_ID");

use crate::history::ResolvedHistory;
use crate::ir::Program;
use crate::praxis::{PraxisReport, VerifyOptions};

/// Parse and resolve provenance history of a PX document into `(Program, ResolvedHistory)`.
pub fn load(source: &str) -> Result<(Program, ResolvedHistory), String> {
    let prog = parser::parse_program(source)?;
    let hist = history::resolve_history(&prog)?;
    Ok((prog, hist))
}

/// Pure zero-I/O load and verification using explicit in-memory artifacts, observation log, and options.
pub fn load_and_verify_pure(
    source: &str,
    opts: &VerifyOptions,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let (prog, hist) = load(source)?;
    let report = praxis::verify_praxis_pure(&prog, &hist, opts);
    Ok((prog, hist, report))
}
