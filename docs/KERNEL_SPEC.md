# PX 0.5 Minimal Kernel Specification

> Grounded directly in [`docs/THEORY.md`](THEORY.md) (Practice, Historicity, Human Mode of Existence).  
> Pure Rust (`#![forbid(unsafe_code)]`, zero external crates, offline reproducible, `RUSTFLAGS="-D warnings"`).

---

## 1. Architecture Overview

PX 0.5 is a strict superset of PX 0.4. Every existing PX 0.4 document (`world`/`use`/`observe`/`derive`/`retract`/`commit`) remains valid and preserves its exact mathematical semantics, while the five surgical gaps identified in `docs/THEORY.md` Section 4.3 are closed by four dedicated kernel modules:

| Module | File | Responsibility |
|---|---|---|
| **Unified IR** | `src/ir.rs` | Immutable typed IR: PX 0.4 worlds/uses/events + PX 0.5 `tobe` (no `done`), `tobe_change`, `relation` (mandatory `cancel`), `allow`, `subject`, `situation`, `Modality`, `Outcome`, `Claim`, `broke`, `ask`, `decide` |
| **Parser** | `src/parser.rs` | Single unified grammar enforcing syntactic guardrails (`tobe done` rejected, `cancel` & `because` required non-empty) |
| **Provenance DAG** | `src/history.rs` | FIPS 180-4 SHA-256 content-addressed append-only DAG, circular-evidence blocking (`assuming`), retraction propagation (for both `observe`/`derive` and `claim`), explicit human `commit` boundary |
| **4-State & Conflict** | `src/eval.rs` | `UNSUPPORTED` / `CONFLICT` (exact MUS/MCS + MCS-robust consensus) / `READY` / `BREAKDOWN` + leave-one-out sensitivity |
| **Use-Relative Inquiry** | `src/inquire.rs` | Exact minimax (`|W| <= 64`) & submodular EC², batch minimal cover, legal `INDISTINGUISHABLE` terminal leaves |
| **Practice Verifier** | `src/praxis.rs` | `P1`–`P3`–`P6` verifier: proposition-before-tool, modality lattice, empty-check & Lean-`sorry` blocker, `seen-green` anti-false-red gate, selective `NeedsReread`, `broke` override, jargon firewall, Lean-style `axioms` trust ledger |
| **Anti-Tamper Pin Lock** | `src/pin.rs` | AEL-inspired SHA-256 lockfile (`.pins`) over committed `tobe`, `relation`, `subject`, on-disk `artifact` bytes, `situation`, `world`, `use`; unauthorized edits exit with **code `3`** |
| **Human Handback** | `src/render.rs` | `P6` outbound deformalized circumspection renderer: first-glance verdict naming `tobe` & unheld/broken relations, zero internal jargon on default output, broken-first order, dedicated `ask` block, folded `--full` appendix |
| **Observation Bridge** | `src/runner.rs` | Thin declarative `observe` & `replay` runner (zero embedded scripting): executes declared `subject.run`, maps exit codes (`0 -> green`, `126/127/signal/missing/Lean-sorry -> unreadable`, else `red`), writes SHA-256 hash-chained `.obs.jsonl` |

---

## 2. Grammar & Hard Kernel Rules (`P1`–`P6`)

### 2.1 `P1` & `P3` Practice & Historicity Primitives
```px
tobe <id> "<ongoing human goal>" [by=<actor>]
tobe <id> changed "<new goal>" because "<human verbatim reason>" [by=<actor>]

relation <id> "<plain activity statement>" {
    under=<tobe_id>,
    cancel="<what breaks in the activity if this relation is cancelled>",
    [source="<human origin or verbatim>"],
    [author=<actor>],
    [use=<px04_use_name>]
}

broke <id> on <relation_id> "<when/how it broke in real use>" [by=<actor>] [at="<date/rev>"]
allow "<term>" because "<why this term belongs to the human's own activity>"
```
- **No `done` on `tobe`**: `tobe g done ...` or `done=...` is a hard parse error (`保住了 ≠ 成了`).
- **Proposition before tool**: declaring `subject` or `claim` with zero `relation`s fails with `E_NO_RELATION`.
- **Selective re-reading**: `tobe g changed ... because "..."` marks subordinate relations under `g` whose latest valid claim predates the change as `NeedsReread`, while leaving relations under other unchanged `tobe`s untouched.
- **Practical breakdown feedback**: `broke` overrides any earlier supporting claim to `Broken` and surfaces first in `handback`; once a newer post-break claim holds, `ever_broke` remains visible in `handback`.

### 2.2 `P2` Modality Lattice & Anti-False-Red Gate
```px
subject <id> {
    kind=<proof|model|property|static|cases|measured|replay>,
    [run="<shell command>"],
    [instrument="<lean|ssot|ael|shell|manual>"],
    [artifact="<relative file path>"],
    [green="<meaning>"], [red="<meaning>"], [unreadable="<meaning>"], [note="<desc>"]
}

situation <id> "<human-language situation>" [{
    [setup="<cmd/state>"], [family=<family_name>], [rev="<version>"], [expected=<green|red|unreadable>]
}]

claim <id> for <relation_id> {
    modality=<necessary|model|general|cases|measured|unchanged|sorry>,
    [verdict=<holds|flips|noeffect|violated|sorry|hole>],
    [subject=<subject_id>],
    [situation=<situation_id>],
    [family=<family_name>],
    [outcome=<green|red|unreadable>],
    [rev="<version>"],
    [seen_green=<baseline_claim_id>],
    [detail="<human detail>"],
    [use=<px04_use_name>]
}
```
- **Modality bounds**:
  - `necessary` requires `kind=proof` (and if bound to a `.lean` / `instrument="lean"` artifact, the kernel scans for uncommented `sorry` and rejects with `E_LEAN_SORRY`).
  - `model` requires `kind in {proof, model}` or a bound `PX 0.4` `use`.
  - `general` requires `kind in {proof, model, property, static}` OR (`kind in {cases, replay}` backed by a declared `family` with `>= 1` concrete `situation`).
  - Bare `cases` / `measured` cannot claim `general`, `model`, or `necessary` (`E_MODALITY_OVERCLAIM`).
- **Empty-check & vacuous-truth blocker**: trivial no-op commands (`""`, `true`, `:`, `exit 0`), missing/empty artifacts, empty `family` (`0` situations), `outcome=unreadable`, omitted `outcome` on a subject-bound claim, or unbound supporting prose claims are all hard-rejected (`E_EMPTY_CHECK`, `E_EMPTY_ARTIFACT`, `E_EMPTY_FAMILY`, `E_UNREADABLE_AS_HOLD`, `E_MISSING_OUTCOME`, `E_UNBOUND_CLAIM`).
- **Anti-false-red `seen-green` gate**: any supporting claim with `outcome=red` (e.g., `verdict=flips` or guard rejection) requires an active same-`subject`, same-`rev` `outcome=green` baseline/positive-control claim (`E_NO_SEEN_GREEN`).

### 2.3 `P6` Human Decision Handback & Trust Boundary
```px
ask <id> "<plain question only the human can decide>" [{
    [under=<tobe_id>], [relation=<rel_id>], [options="<a | b>"], [why="<reason>"]
}]
decide <id> on <ask_id> by <actor> "<human decision>"
```

---

## 3. CLI Reference & Exit Codes

```bash
praxis check <file.px> [--pins <file.pins>] [--allow-spec-edit] [--strict-jargon] [--json]
praxis handback <file.px> [--full] [--pins <file.pins>] [--allow-spec-edit] [--strict-jargon] [--json]
praxis axioms <file.px> [--json]
praxis pin <file.px> [--pins <file.pins>]
praxis observe <file.px> --subject <id> [--situation <id>] [--rev <rev>] [--cwd <dir>] [--log <file.jsonl>] [--json]
praxis replay <file.px> --log <file.jsonl> [--cwd <dir>] [--exec] [--json]
praxis eval <file.px> [--use <name>] [--json]
praxis inquire <file.px> --use <name> [--mode adaptive|batch] [--strategy auto|exact|ec2] [--json]
praxis sensitivity <file.px> [--use <name>] [--json]
praxis trace <file.px> [--json]
```

| Exit Code | Meaning |
|---|---|
| `0` | Verification / observation / replay succeeded |
| `1` | Parse error, verification violation (`E_*`), strict jargon failure, or runtime error |
| `3` | **Unauthorized tampering** — pinned `tobe`/`relation`/`subject`/`artifact`/`situation`/`world`/`use` modified or deleted without `--allow-spec-edit`, or `.obs.jsonl` SHA-256 hash chain broken |
