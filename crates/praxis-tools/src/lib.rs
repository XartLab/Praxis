#![forbid(unsafe_code)]
//! `praxis-tools`: Pure zero-I/O, zero-unsafe, zero-external-crate analysis, projection,
//! rendering, mutation, diffing, onboarding, and reporting suite for Praxis (`PX 0.5`).
//!
//! Physically isolated outside `praxis-kernel` so edits to static linters, HTML reports,
//! language parsers, mutators, or review renderers NEVER alter `PRAXIS_KERNEL_BUILD_ID`
//! and can NEVER be imported by the independent minimal verifier `praxis-core`.

pub mod advise;
pub mod anchor;
pub mod diff;
pub mod explain;
pub mod mutate;
pub mod onboard;
pub mod render;
pub mod review;
pub mod sarif;
pub mod scale_tools;
pub mod survey;
pub mod sync;
pub mod vet;
