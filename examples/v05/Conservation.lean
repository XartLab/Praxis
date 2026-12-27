-- Minimal Lean 4 proof artifact bound to examples/v05/delegated_release.px
-- Contains zero `sorry`; hashed into `.pins` and scanned by the PX 0.5 kernel.
theorem balance_conserved (a b delta : Nat) (h : delta <= a) :
    (a - delta) + (b + delta) = a + b := by
  omega
