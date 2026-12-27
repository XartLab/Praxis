# PX 0.4 Kernel Specification

PX 0.4 is a pure-Rust, zero-dependency minimal formal kernel (`#![forbid(unsafe_code)]`).
It formalizes situated evidence tracking, conflict localization, and use-relative inquiry without replacing human practical commitment or forcing domain-specific hardcoding.

---

## 1. Design Boundary

1. **Situated Practice (Praxis)**: Evaluation and inquiry are always relative to an explicit `use ... ask ...`. If all surviving candidate worlds agree on the requested `ask` attributes, the use is immediately `READY`—the kernel never demands unnecessary full world identification.
2. **Historicity**: History is an append-only, SHA-256 content-addressed DAG (`observe`, `derive`, `retract`, `commit`). Retraction never erases past events; it appends a withdrawal node that propagates through derived descendants and flags affected prior human commits as `STALE`.
3. **Human Commitment Boundary (K2)**: `commit` is an explicit act by a named actor on a named `use`. No `world`, `observe`, `derive`, `eval`, or `inquire` operation can synthesize or infer a `commit`.

---

## 2. Unified Grammar

Comments start with `#`. Statements end with newline or `;`; `{ ... }` blocks may span multiple lines.

Values support:
- Booleans: `true`, `false`
- Exact integers & reduced rationals: `10`, `-3`, `103/10`, `11.75` (exact rational `47/4`, zero floating-point equality drift)
- Quoted strings: `"exchange turnover summary"`
- Bare symbols: `resend`, `P`, `61000->61000`

### Statements

```text
have <cap1> [<cap2> ...]
probe <attr> [cost=<pos_num>]
world <id> [weight=<pos_num>] { <attr>=<val> [, ...] }
use <name> ask <a1> [...] [probes <p1> [...]] [needs <c1> [...]]
observe <id> <attr>=<val> [source=<str|sym>]
derive <id> from <p1> [...] [assuming <w1> [...]] -> <attr>=<val> [note=<str|sym>]
retract <target_id> [as <id>] [reason=<str|sym>]
commit <id> by <actor> on <use_name> [note=<str|sym>]
```

Reserved virtual attribute: `_world` evaluates to each world's own `<id>` (so full world identification is simply `use identify ask _world ...`).

---

## 3. Formal Semantics

### 3.1 Provenance DAG (`history`)

Every event $e_i$ receives a deterministic FIPS 180-4 SHA-256 digest over its canonical fields and parent digests.

- **Acyclicity**: Every `derive` parent and `retract` target must appear earlier in the log.
- **Transitive assumption set**:
  $$A(e) = A_{\text{own}}(e) \cup \bigcup_{p \in \text{parents}(e)} A(p)$$
- **Circularity guard**: Any active `derive` with $A(e) \neq \emptyset$ is recorded in the DAG as `BLOCKED_CIRCULAR` and excluded from independent filtering evidence $E$.
- **Retraction propagation**: Retracting $e$ marks $e$ `RETRACTED` and marks every descendant `derive` `INVALIDATED_BY_ANCESTOR`.
- **Commit staleness**: Each `commit` binds the SHA-256 fingerprint of the active independent evidence set at commit time. If the `use` later leaves `READY` or the active evidence fingerprint changes, its commit status becomes `STALE`.

### 3.2 Four-State Evaluation (`eval`)

Let $W$ be the finite candidate world set and $E$ the active independent evidence set.
Define $W(S) = \{w \in W \mid \forall (a=v) \in S,\; w[a] = v\}$.

For a given `use u`:
1. **`UNSUPPORTED`**: Any capability in `u.needs` is absent from `have`, or any surviving world lacks an attribute in `u.ask`.
2. **`CONFLICT`**: $W(E) = \emptyset$. The kernel computes:
   - Exact cardinality-ordered **MUS** (Minimal Unsatisfiable Subsets) of $E$ (exact for $\le 24$ non-trivial evidence items; deletion-shrink fallback above 24).
   - All **MCS** (Maximal Consistent Subsets) via exact minimal hitting-set duality over the MUSes.
   - **Conflict-invariant consensus (`robust_value`)**: if every MCS yields the exact same unanimous `u.ask` value, that value is reported explicitly so conflict-independent uses are not blindly shelved.
3. **`READY`**: $W(E) \neq \emptyset$ and all $w \in W(E)$ agree on `u.ask` ($|\text{classes}(W(E))| = 1$).
4. **`BREAKDOWN`**: $|\text{classes}(W(E))| \ge 2$. Reports all equivalence classes and a deterministic **minimal witness pair** $(w_a, w_b)$ from distinct classes minimizing non-`ask` Hamming distance.

**Single-Premise Withdrawal Sensitivity (`sensitivity`)**: For any `READY` use, lists each $e \in E$ whose solo removal $E \setminus \{e\}$ flips the use to `BREAKDOWN`.

### 3.3 Unified Equivalence Class Inquiry (`inquire`)

Given surviving worlds $W_s = W(E)$, equivalence classes $C(w) = w[\text{ask}]$, world weights $\mu(w)$, and eligible probes $P$ with costs $c(p)$:

- **Adaptive Exact Minimax (`--strategy exact`, default for $|W_s| \le 64$)**: Memoized DP over `u64` world bitmasks minimizing worst-case probe cost (tie-broken by weighted expected cost, then probe name).
- **Adaptive Submodular $EC^2$ (`--strategy ec2`, automatic for $|W_s| > 64$)**: Greedily selects the probe maximizing expected cut cross-class edge weight per unit cost:
  $$\Delta_{EC^2}(p \mid S) = W_{\text{edges}}(S) - \sum_v \frac{\mu(S_v)}{\mu(S)} W_{\text{edges}}(S_v), \quad \text{score}(p) = \frac{\Delta_{EC^2}(p \mid S)}{c(p)}$$
- **Legal `INDISTINGUISHABLE` Leaf**: Whenever no probe $p \in P$ separates any cross-class pair in $S$, both adaptive and batch planners terminate cleanly with `INDISTINGUISHABLE` and report the residual classes rather than failing.
- **Batch Minimal Probe Cover (`--mode batch`)**: Computes the exact minimum-cost, minimum-cardinality hitting set over all distinguishable cross-class pairs (branch-and-bound with dominance pruning for $\le 24$ undominated probes; greedy weighted set cover fallback above 24) and emits the complete lookup table.

---

## 4. CLI Reference

```bash
praxis check <file.px>
praxis eval <file.px> [--use <name>] [--json]
praxis inquire <file.px> --use <name> [--mode adaptive|batch] [--strategy auto|exact|ec2] [--json]
praxis sensitivity <file.px> [--use <name>] [--json]
praxis trace <file.px> [--json]
```
