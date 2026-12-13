import StubGen
import Policy

namespace Slh

theorem stubDispatch (blake : Hash) (pin : Bytes) (extension : Nat → Option Bytes)
    (execute : Bytes → Option Verdict) :
    Gen.stub blake pin extension execute = match extension 7 with
      | none => some .deny
      | some raw => if blake raw = pin then execute raw else some .deny := by
  cases found : extension 7 <;> simp [Gen.stub, found]

theorem stubMissing (blake : Hash) (pin : Bytes) (extension : Nat → Option Bytes)
    (execute : Bytes → Option Verdict) (missing : extension 7 = none) :
    Gen.stub blake pin extension execute = some .deny := by
  rw [stubDispatch, missing]

theorem stubMismatch (blake : Hash) (pin raw : Bytes) (extension : Nat → Option Bytes)
    (execute : Bytes → Option Verdict) (found : extension 7 = some raw) (different : blake raw ≠ pin) :
    Gen.stub blake pin extension execute = some .deny := by
  simp [stubDispatch, found, different]

theorem stubMatch (blake : Hash) (raw : Bytes) (extension : Nat → Option Bytes)
    (execute : Bytes → Option Verdict) (found : extension 7 = some raw) :
    Gen.stub blake (blake raw) extension execute = execute raw := by
  simp [stubDispatch, found]

theorem stubVaultExact (sha blake : Hash) (shaWidth : HashWidth sha) (blakeWidth : HashWidth blake)
    (hybrid mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx)
    (primarySize : keys.primary.length = 32) (bounds : Bounds tx)
    (expected : Bytes) (extension : Nat → Option Bytes) (execute : Bytes → Option Verdict)
    (found : extension 7 = some expected)
    (decoded : execute expected = (Gen.route blake hybrid mainnet keys witness tx).resolve (Gen.verify sha)) :
    Gen.stub blake (blake expected) extension execute =
      some (policySpec sha blake hybrid mainnet keys witness tx) := by
  rw [stubMatch blake expected extension execute found, decoded,
    vaultExact sha blake shaWidth blakeWidth hybrid mainnet keys witness tx primarySize bounds]

theorem stubAlternative (blake : Hash) (expected : Bytes) (extension : Nat → Option Bytes)
    (execute : Bytes → Option Verdict)
    (passed : Gen.stub blake (blake expected) extension execute ≠ some .deny) :
    (extension 7 = some expected ∧ Gen.stub blake (blake expected) extension execute = execute expected) ∨
    ∃ other, extension 7 = some other ∧ other ≠ expected ∧ blake other = blake expected := by
  cases found : extension 7 with
  | none => exact (passed (stubMissing blake _ extension execute found)).elim
  | some raw =>
    by_cases same : raw = expected
    · subst raw
      exact .inl ⟨rfl, stubMatch blake expected extension execute found⟩
    · right
      refine ⟨raw, rfl, same, ?_⟩
      apply Classical.byContradiction
      intro different
      exact passed (stubMismatch blake _ raw extension execute found different)

end Slh
