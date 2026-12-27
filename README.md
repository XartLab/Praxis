# Praxis (`PX 0.4`)

A minimal, zero-dependency, pure-Rust formal kernel (`#![forbid(unsafe_code)]`) for situated provenance, conflict decomposition, and use-relative inquiry.

## Orientation

Praxis approaches formalization from **practice (实践性)**, **historicity (历史性)**, and the **human mode of existence (人的生存方式)**:

- Formalization is a local resource for situated action, not a substitute for human judgment.
- When all surviving interpretations agree on what the current practical `use` asks for, work continues (`READY`).
- When interpretations diverge (`BREAKDOWN`) or independent observations contradict (`CONFLICT`), the kernel exposes the sharpest counterexample witness pair, exact minimal conflicting subsets (MUS), conflict-invariant uses across all maximal consistent repairs (MCS), or minimal distinguishing probes.
- History is append-only and SHA-256 content-addressed: circular derivations that rely on candidate-world assumptions are structurally blocked from masquerading as independent evidence, retractions propagate along the provenance DAG, and human `commit` records are never inferred automatically.

## Architecture (`src/`)

| Module | Responsibility |
|---|---|
| `src/ir.rs` | Unified immutable IR (`Rational`, `Value`, `World`, `UseSpec`, `Event`, `Program`) |
| `src/parser.rs` | Single unified PX 0.4 lexer & parser (replaces 8 legacy dialects) |
| `src/history.rs` | FIPS 180-4 SHA-256 content-addressed Provenance DAG, circularity guard, retraction propagation, K2 commit tracking |
| `src/eval.rs` | 4-state evaluation (`UNSUPPORTED` / `CONFLICT` + exact MUS/MCS / `READY` / `BREAKDOWN`), witness pairs, withdrawal sensitivity |
| `src/inquire.rs` | Unified Equivalence Class Determination: exact minimax (`|W| <= 64`), adaptive submodular `EC2`, batch minimal probe cover, legal `INDISTINGUISHABLE` leaves |
| `src/main.rs` | Zero-dependency CLI (`check`, `eval`, `inquire`, `sensitivity`, `trace`) with text & `--json` output |

Full specification: `docs/KERNEL_SPEC_v04.md`.

## Quick Start

```bash
cargo test

cargo run -- check examples/v04/tdx_circular_guard.px
cargo run -- eval examples/v04/tdx_conflict_mus.px
cargo run -- inquire examples/v04/grasp323_61000_boundary.px --use identify_rule --mode adaptive
cargo run -- inquire examples/v04/tdx_leak_fraction.px --use Count --mode batch
cargo run -- trace examples/v04/tdx_circular_guard.px
```

## Examples (`examples/v04/`)

- `grasp323_22567.px`: Grasp323 timing rules expressed purely in `.px` (zero Rust hardcoding), contrasting full identification vs. use-relative early stopping.
- `grasp323_61000_boundary.px`: Reproduces the `61000 ms` boundary where `minute` and `both` collapse identically, terminating cleanly with `INDISTINGUISHABLE` instead of crashing.
- `tdx_circular_guard.px`: Structurally blocks circular UI-derived evidence (`assuming R`) and transitive downstream derivations.
- `tdx_conflict_mus.px`: Exact MUS `{obs_vol10, obs_vol14}` and MCS-robust preservation of `High=12` while `Count`/`Volume`/`VWAP` break.
- `tdx_leak_fraction.px`: Exact rational `11.75` (`47/4`) missing-tick hypothesis with cost-aware probe selection.

## Historical Archive

`docs/experiments/` preserves the earlier empirical evaluations (`inheritance-01`, `use-02`, `pr-01`) read-only as a baseline record of prior limitations (null effect vs. prose, ceiling effect, verbosity overhead).
