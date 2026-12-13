import Proof

namespace Slh

theorem subSafe (left right : Int) (lower : -2147483648 ≤ left - right) (upper : left - right < 2147483648) :
    checkedSub (some left) (some right) = some (left - right) := checkedOfBounds _ lower upper

def encoded (value : Nat) : SInt := some (Int.ofNat value)

def messageDigits : List W8 → List Nat
  | [] => []
  | raw :: rest => raw.toNat / 16 :: raw.toNat % 16 :: messageDigits rest

def checksum (digits : List Nat) : Nat := (digits.map (fun digit => 15 - digit)).sum

def alignedSuffix (total : Nat) : List Nat :=
  let aligned := total * 16
  let upper := aligned / 256 % 256
  let lower := aligned % 256
  [upper / 16, upper % 16, lower / 16]

def wotsFold : List W8 → SInt → List SInt × SInt
  | [], previous => ([], previous)
  | raw :: rest, previous =>
    let (high, low, next) := Gen.wotsStep raw previous
    let (digits, total) := wotsFold rest next
    (high :: low :: digits, total)

def wotsTail (total : SInt) : List SInt :=
  let (high, middle, low) := Gen.wotsSuffix total
  [high, middle, low]

def wotsOutput (node : List W8) : List SInt :=
  let (digits, total) := wotsFold node Gen.wotsStart
  total :: (digits ++ wotsTail total)

theorem wotsStepExact (raw : W8) (previous : Nat) (room : previous ≤ 450) :
    Gen.wotsStep raw (encoded previous) =
      (encoded (raw.toNat / 16), encoded (raw.toNat % 16),
       encoded (previous + (15 - raw.toNat / 16) + (15 - raw.toNat % 16))) := by
  have limit := raw.isLt
  simp (disch := omega) [Gen.wotsStep, encoded, byteExact, divSafe, remSafe, addSafe, subSafe]
  omega

theorem messageDigitsExact (node : List W8) : (messageDigits node).length = 2 * node.length ∧
    (∀ digit ∈ messageDigits node, digit < 16) ∧ checksum (messageDigits node) ≤ 30 * node.length := by
  induction node with
  | nil => simp [messageDigits, checksum]
  | cons raw rest previous =>
    have limit := raw.isLt
    have bound := previous.2.2
    simp only [messageDigits, List.length_cons]
    refine ⟨by omega, ?_, ?_⟩
    · intro digit member
      simp only [List.mem_cons] at member
      rcases member with high | low | tail
      · omega
      · omega
      · exact previous.2.1 digit tail
    · simp only [checksum, List.map_cons, List.sum_cons] at bound ⊢
      omega

theorem wotsFoldExact (node : List W8) (previous : Nat) (room : previous + 30 * node.length ≤ 480) :
    wotsFold node (encoded previous) =
      ((messageDigits node).map encoded, encoded (previous + checksum (messageDigits node))) := by
  induction node generalizing previous with
  | nil => simp [wotsFold, messageDigits, checksum]
  | cons raw rest inductionHypothesis =>
    simp only [List.length_cons] at room
    rw [wotsFold, wotsStepExact raw previous (by omega)]
    dsimp only
    rw [inductionHypothesis _ (by omega)]
    simp only [messageDigits, checksum, List.map_cons, List.sum_cons, Nat.add_assoc]

theorem wotsSuffixExact (total : Nat) (valid : total ≤ 480) :
    wotsTail (encoded total) = (alignedSuffix total).map encoded ∧
    (∀ digit ∈ alignedSuffix total, digit < 16) ∧ total * 16 < 65536 := by
  refine ⟨?_, ?_, by omega⟩
  · simp (disch := omega) [wotsTail, Gen.wotsSuffix, encoded, alignedSuffix, divSafe, remSafe]
    omega
  · intro digit member
    simp [alignedSuffix] at member
    omega

theorem wotsExact (node : List W8) (size : node.length = 16) :
    let total := checksum (messageDigits node)
    let digits := messageDigits node ++ alignedSuffix total
    wotsOutput node = (total :: digits).map encoded ∧ total ≤ 480 ∧
      digits.length = 35 ∧ ∀ digit ∈ digits, digit < 16 := by
  have spec := messageDigitsExact node
  have limit : checksum (messageDigits node) ≤ 480 := by omega
  have suffix := wotsSuffixExact _ limit
  dsimp only
  refine ⟨?_, limit, ?_, ?_⟩
  · unfold wotsOutput
    rw [show Gen.wotsStart = encoded 0 from rfl, wotsFoldExact node 0 (by omega), Nat.zero_add]
    simp only [suffix.1, List.map_cons, List.map_append]
  · simp [spec.1, size, alignedSuffix]
  · intro digit member
    exact (List.mem_append.mp member).elim (spec.2.1 digit) (suffix.2.1 digit)

end Slh
