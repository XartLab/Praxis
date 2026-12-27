//! Host filesystem adapter over pure zero-I/O `praxis_kernel::praxis`.

pub use praxis_kernel::praxis::{
    lean_source_contains_sorry, scan_jargon, verify_praxis_pure, AskState, AxiomEntry,
    HardViolation, HonestTier, JargonLeak, PraxisReport, RelationEval, RelationStatus, TobeState,
    VerifyOptions, JARGON_DENYLIST_EN, JARGON_DENYLIST_ZH,
};

use crate::history::ResolvedHistory;
use crate::ir::Program;
use std::fs;
use std::path::Path;

/// Load any declared `subject.artifact` files from `dir` into `opts.artifacts` / `opts.missing_artifacts`.
pub fn populate_artifacts_from_dir(prog: &Program, dir: &Path, opts: &mut VerifyOptions) {
    for s in &prog.subjects {
        if let Some(art) = &s.artifact {
            if opts.artifacts.contains_key(art) || opts.missing_artifacts.contains_key(art) {
                continue;
            }
            let p = dir.join(art);
            match fs::read(&p) {
                Ok(bytes) => {
                    opts.artifacts.insert(art.clone(), bytes);
                }
                Err(e) => {
                    opts.missing_artifacts.insert(art.clone(), e.to_string());
                }
            }
        }
    }
}

/// Backwards-compatible PX 0.5 verifier wrapper delegating to `praxis_kernel::praxis::verify_praxis_pure`.
pub fn verify_praxis(
    prog: &Program,
    hist: &ResolvedHistory,
    base_dir: Option<&Path>,
) -> PraxisReport {
    let mut opts = VerifyOptions::default();
    if let Some(dir) = base_dir {
        populate_artifacts_from_dir(prog, dir, &mut opts);
    }
    verify_praxis_pure(prog, hist, &opts)
}
