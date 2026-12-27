#![forbid(unsafe_code)]
//! PX 0.5 minimal pure-Rust kernel facade (zero external third-party crates).
//!
//! All zero-I/O trusted verification logic lives in `crates/praxis-kernel` (`praxis_kernel`).
//! This root crate re-exports `praxis_kernel` modules directly (keeping 100% API compatibility
//! with all existing tests) and provides thin filesystem/process adapters in `pin`, `praxis`,
//! and `runner`.

pub use praxis_kernel::diff;
pub use praxis_kernel::eval;
pub use praxis_kernel::gate;
pub use praxis_kernel::history;
pub use praxis_kernel::inquire;
pub use praxis_kernel::ir;
pub use praxis_kernel::mutate;
pub use praxis_kernel::obs;
pub use praxis_kernel::parser;
pub use praxis_kernel::render;
pub use praxis_kernel::sarif;
pub use praxis_kernel::trust;
pub use praxis_kernel::vet;
pub use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;

pub mod doctor;
pub mod pin;
pub mod praxis;
pub mod runner;
pub mod scaffold;
pub mod skill;

use crate::history::ResolvedHistory;
use crate::ir::Program;
use crate::praxis::{PraxisReport, VerifyOptions};
use std::path::Path;

/// Parse and resolve provenance history of a PX document into `(Program, ResolvedHistory)`.
pub fn load(source: &str) -> Result<(Program, ResolvedHistory), String> {
    praxis_kernel::load(source)
}

/// Pure zero-I/O load and verification directly through `praxis-kernel`.
pub use praxis_kernel::load_and_verify_pure;

/// Parse, resolve history, and run full PX 0.5 P1-P6 deterministic verification (backwards-compatible).
pub fn load_and_verify(
    source: &str,
    base_dir: Option<&Path>,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let (prog, hist) = load(source)?;
    let report = praxis::verify_praxis(&prog, &hist, base_dir);
    Ok((prog, hist, report))
}

/// Parse, resolve history, and run verification with full hardening options (`.obs.jsonl`, `--require-obs-log`, etc.).
pub fn load_and_verify_with_options(
    source: &str,
    base_dir: Option<&Path>,
    mut opts: VerifyOptions,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let (prog, hist) = load(source)?;
    if let Some(dir) = base_dir {
        praxis::populate_artifacts_from_dir(&prog, dir, &mut opts);
    }
    let report = praxis_kernel::praxis::verify_praxis_pure(&prog, &hist, &opts);
    Ok((prog, hist, report))
}
