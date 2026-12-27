/-!
  # PraxisSoundness.lean — External Zero-Cargo-Dependency Lean 4 Meta-Proof

  Formalizes the three core soundness invariants of `praxis-kernel` (`PX 0.5.0`)
  using Lean 4 core (`Init`) exclusively (zero Mathlib dependency, zero Cargo
  workspace dependency — lives strictly under `proofs/lean4/`):

  1. **BFS Taint Isolation Soundness (`taint_isolation_sound`)** — I10 / `gate.rs`:
     If relation `r` transitively depends on any directly tainted or cyclic relation `u`,
     then `r` belongs to the transitive taint closure and can never be classified as
     `HonestTier.verifiedHeld`.
  2. **Dual-Slot Zero-Contamination Soundness (`without_holes_clean_sound`)** — I23 / `praxis.rs`:
     In the strict `without-holes` acceptance slot, `clean = true` implies zero active
     `TrustedAdmission` bypasses, zero active `sorry`/`hole` claims, and every verified
     observation record belongs exclusively to `without-holes`.
  3. **Epistemic Modality Monotonicity & Hash-Chain Binding Soundness** — I6 / I8 / I9:
     - `modality_monotone_no_overclaim`: `cases` / `measured` instruments can never
       discharge `necessary` or `model` claims, and `cases` cannot discharge `general`
       without a non-empty situation family.
     - `hash_chain_tamper_propagates`: under collision-resistant compression `H`,
       altering any prefix record strictly changes the chain tip digest.

  Toolchain note: This file contains ZERO `sorry` axioms. Mechanical typechecking
  requires an external Lean 4 binary (`lean proofs/lean4/PraxisSoundness.lean`);
  the Co-Scientist sandbox used during Phase 5 does not bundle `lean`/`lake`, so
  local CI checks zero-`sorry` hygiene while external Lean 4 CI verifies the proof.
-/

namespace PraxisSoundness

-- ============================================================================
-- 1. BFS Taint Isolation Soundness (Invariant I10)
-- ============================================================================

/-- Honest three-tier classification mirroring `praxis_kernel::praxis::HonestTier`. -/
inductive HonestTier where
  | verifiedHeld
  | boundedOrAttention
  | unverifiedOrBlocked
  deriving DecidableEq, Repr

/-- Transitive dependency relation `DependsTrans deps r u`: `r` depends on `u` in >= 1 hops. -/
inductive DependsTrans {α : Type} (deps : α → α → Prop) : α → α → Prop where
  | step {a b : α} : deps a b → DependsTrans deps a b
  | trans {a b c : α} : deps a b → DependsTrans deps b c → DependsTrans deps a c

/-- A relation `r` is blocked whenever it reaches a directly tainted or cyclic node `u`. -/
def IsBlocked {α : Type} (deps : α → α → Prop) (directTaint : α → Prop) (r : α) : Prop :=
  ∃ u, DependsTrans deps r u ∧ directTaint u

/-- Effective tier assignment after applying taint-isolation gate (`gate.rs`). -/
def gatedTier {α : Type} (deps : α → α → Prop) (directTaint : α → Prop)
    (rawTier : α → HonestTier) (r : α)
    [Decidable (IsBlocked deps directTaint r)] : HonestTier :=
  if IsBlocked deps directTaint r then HonestTier.unverifiedOrBlocked else rawTier r

/-- Theorem 1a: Transitive closure stability — if `r` depends on `m` and `m` is blocked, `r` is blocked. -/
theorem blocked_propagates_upstream {α : Type} {deps : α → α → Prop} {directTaint : α → Prop}
    {r m : α} (hEdge : deps r m) (hBlocked : IsBlocked deps directTaint m) :
    IsBlocked deps directTaint r := by
  rcases hBlocked with ⟨u, hReach, hTaint⟩
  exact ⟨u, DependsTrans.trans hEdge hReach, hTaint⟩

/-- Theorem 1b: Taint Isolation Soundness — no relation transitively depending on a tainted node
    can ever be assigned `HonestTier.verifiedHeld`. -/
theorem taint_isolation_sound {α : Type} {deps : α → α → Prop} {directTaint : α → Prop}
    (rawTier : α → HonestTier) (r u : α)
    [Decidable (IsBlocked deps directTaint r)]
    (hReach : DependsTrans deps r u) (hTaint : directTaint u) :
    gatedTier deps directTaint rawTier r ≠ HonestTier.verifiedHeld := by
  have hB : IsBlocked deps directTaint r := ⟨u, hReach, hTaint⟩
  simp [gatedTier, hB]

-- ============================================================================
-- 2. Dual-Slot Isolation / Zero Contamination Soundness (Invariant I23)
-- ============================================================================

inductive Slot where
  | withoutHoles
  | withHoles
  deriving DecidableEq, Repr

structure SlotReport where
  requiredSlot : Option Slot
  kernelValid : Bool
  trustedBypassCount : Nat
  activeSorryOrHoleCount : Nat
  unverifiedOrFailCount : Nat
  obsSlots : List (Option Slot)
  deriving Repr

/-- Exact predicate for slot-contamination check (`praxis.rs` I23). -/
def hasSlotContamination (rep : SlotReport) : Prop :=
  match rep.requiredSlot with
  | none => False
  | some req =>
      (∃ s ∈ rep.obsSlots, s ≠ some req) ∨
      (req = Slot.withoutHoles ∧ (rep.trustedBypassCount > 0 ∨ rep.activeSorryOrHoleCount > 0))

/-- Clean acceptance predicate when `without-holes` is enforced. -/
def isCleanWithoutHoles (rep : SlotReport) : Prop :=
  rep.requiredSlot = some Slot.withoutHoles ∧
  rep.kernelValid = true ∧
  ¬ hasSlotContamination rep ∧
  rep.trustedBypassCount = 0 ∧
  rep.unverifiedOrFailCount = 0

/-- Theorem 2: Dual-Slot Zero-Contamination Soundness — a clean verdict in `without-holes`
    guarantees zero `TrustedAdmission` bypasses, zero active `sorry`/`hole` claims,
    and every logged observation matches `some Slot.withoutHoles`. -/
theorem without_holes_clean_sound (rep : SlotReport) (hClean : isCleanWithoutHoles rep) :
    rep.trustedBypassCount = 0 ∧
    rep.activeSorryOrHoleCount = 0 ∧
    ∀ s ∈ rep.obsSlots, s = some Slot.withoutHoles := by
  rcases hClean with ⟨hReq, _hValid, hNoContam, hBypass, _hUnver⟩
  refine ⟨hBypass, ?_, ?_⟩
  · by_cases hSorry : rep.activeSorryOrHoleCount = 0
    · exact hSorry
    · exfalso
      apply hNoContam
      simp only [hasSlotContamination, hReq]
      right
      exact ⟨rfl, Or.inr (Nat.pos_of_ne_zero hSorry)⟩
  · intro s hs
    by_cases hEq : s = some Slot.withoutHoles
    · exact hEq
    · exfalso
      apply hNoContam
      simp only [hasSlotContamination, hReq]
      left
      exact ⟨s, hs, hEq⟩

-- ============================================================================
-- 3. Epistemic Modality Monotonicity & Hash-Chain Binding (Invariants I6/I8/I9)
-- ============================================================================

inductive SubjectKind where
  | proof | model | property | staticCheck | cases | measured | replay
  deriving DecidableEq, Repr

inductive Modality where
  | sorry | unchanged | measured | cases | general | model | necessary
  deriving DecidableEq, Repr

def modalityAllowed (m : Modality) (k : SubjectKind) (hasNonEmptyFamily : Bool) : Bool :=
  match m with
  | Modality.sorry | Modality.unchanged => true
  | Modality.necessary => k == SubjectKind.proof
  | Modality.model => k == SubjectKind.proof || k == SubjectKind.model
  | Modality.general =>
      k == SubjectKind.proof || k == SubjectKind.model ||
      k == SubjectKind.property || k == SubjectKind.staticCheck ||
      (hasNonEmptyFamily && (k == SubjectKind.cases || k == SubjectKind.replay))
  | Modality.cases =>
      k == SubjectKind.proof || k == SubjectKind.model ||
      k == SubjectKind.property || k == SubjectKind.staticCheck ||
      k == SubjectKind.cases || k == SubjectKind.replay
  | Modality.measured =>
      k == SubjectKind.measured || k == SubjectKind.cases || k == SubjectKind.replay

/-- Theorem 3a: Epistemic Modality Monotonicity — concrete `cases` cannot overclaim `necessary`
    or `model`, and cannot overclaim `general` without a non-empty situation family. -/
theorem modality_monotone_no_overclaim :
    modalityAllowed Modality.necessary SubjectKind.cases true = false ∧
    modalityAllowed Modality.model SubjectKind.cases true = false ∧
    modalityAllowed Modality.general SubjectKind.cases false = false ∧
    modalityAllowed Modality.necessary SubjectKind.measured true = false := by
  decide

/-- Abstract hash-chain fold mirroring `.obs.jsonl` `prev_hash -> record_hash` chaining. -/
def chainDigest {Digest Payload : Type} (H : Digest → Payload → Digest)
    (genesis : Digest) : List Payload → Digest
  | [] => genesis
  | p :: rest => chainDigest H (H genesis p) rest

/-- Collision-resistance assumption on the underlying compression function `H` (SHA-256). -/
def CollisionResistant {Digest Payload : Type} (H : Digest → Payload → Digest) : Prop :=
  ∀ d1 d2 p1 p2, H d1 p1 = H d2 p2 → d1 = d2 ∧ p1 = p2

/-- Helper lemma: equal chain tips over equal-length suffix imply equal starting digests. -/
theorem chain_injective_on_prefix {Digest Payload : Type}
    {H : Digest → Payload → Digest} (hCR : CollisionResistant H)
    (suffix : List Payload) :
    ∀ d1 d2, chainDigest H d1 suffix = chainDigest H d2 suffix → d1 = d2 := by
  induction suffix with
  | nil =>
      intro d1 d2 hEq
      exact hEq
  | cons p rest ih =>
      intro d1 d2 hEq
      have hStep := ih (H d1 p) (H d2 p) hEq
      exact (hCR d1 d2 p p hStep).1

/-- Theorem 3b: Hash-Chain Binding Soundness — tampering with a record at any prefix position
    strictly changes the final chain tip digest under collision-resistant `H`. -/
theorem hash_chain_tamper_propagates {Digest Payload : Type}
    {H : Digest → Payload → Digest} (hCR : CollisionResistant H)
    (prefixLog suffixLog : List Payload) (genesis : Digest) (p p' : Payload)
    (hNe : p ≠ p') :
    chainDigest H genesis (prefixLog ++ p :: suffixLog) ≠
    chainDigest H genesis (prefixLog ++ p' :: suffixLog) := by
  intro hEq
  have hSplit : ∀ (l1 l2 : List Payload) (g : Digest),
      chainDigest H g (l1 ++ l2) = chainDigest H (chainDigest H g l1) l2 := by
    intro l1
    induction l1 with
    | nil => intro _ _; rfl
    | cons x xs ih =>
        intro l2 g
        simp [chainDigest, ih]
  rw [hSplit, hSplit] at hEq
  simp only [chainDigest] at hEq
  have hMid := chain_injective_on_prefix hCR suffixLog _ _ hEq
  have hPay := (hCR _ _ p p' hMid).2
  exact hNe hPay

end PraxisSoundness
