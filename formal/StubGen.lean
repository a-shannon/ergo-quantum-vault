import Vault

namespace Slh.Gen

def stub (blake : Hash) (pin : Bytes) (extension : Nat → Option Bytes)
    (execute : Bytes → Option Verdict) : Option Verdict :=
  match extension 7 with
  | none => some .deny
  | some raw =>
    if blake raw == pin then (extension 7).bind execute else some .deny

end Slh.Gen
