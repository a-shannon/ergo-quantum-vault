import Prim
import Wots

namespace Slh

/-- Big-endian positional value, including any leading zero digits. -/
def baseWValue (w : Nat) : List Nat → Nat
  | [] => 0
  | d :: ds => d * w ^ ds.length + baseWValue w ds

def wotsChecksum (w : Nat) (digits : List Nat) : Nat :=
  (digits.map (fun d => (w - 1) - d)).sum

def digitsLE (xs ys : List Nat) : Prop :=
  ∀ i (hi : i < xs.length) (hj : i < ys.length), xs[i] ≤ ys[i]

/-- A strict increase anywhere raises the positional value and lowers the checksum. -/
theorem wotsDigitOrder (w : Nat) (hw : 2 ≤ w) (xs ys : List Nat)
    (size : xs.length = ys.length) (left : ∀ d ∈ xs, d < w) (right : ∀ d ∈ ys, d < w)
    (order : digitsLE xs ys) :
    xs = ys ∨ (baseWValue w xs < baseWValue w ys ∧ wotsChecksum w ys < wotsChecksum w xs) := by
  induction xs generalizing ys with
  | nil => exact .inl (List.eq_nil_of_length_eq_zero size.symm).symm
  | cons x xs ih =>
    cases ys with
    | nil => simp at size
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at size
      simp only [List.forall_mem_cons] at left right
      have head : x ≤ y := order 0 (by simp) (by simp)
      have tail : digitsLE xs ys :=
        fun i hi hj => order (i + 1) (Nat.succ_lt_succ hi) (Nat.succ_lt_succ hj)
      rcases ih ys size left.2 right.2 tail with rfl | ⟨larger, smaller⟩
      · rcases Nat.eq_or_lt_of_le head with rfl | strict
        · exact .inl rfl
        · right
          have pos : 0 < w ^ xs.length := Nat.pow_pos (by omega)
          have weight := Nat.mul_lt_mul_of_pos_right strict pos
          simp only [baseWValue, wotsChecksum, List.map_cons, List.sum_cons]
          omega
      · right
        have weight := Nat.mul_le_mul_right (w ^ ys.length) head
        simp only [baseWValue, size, wotsChecksum, List.map_cons, List.sum_cons] at smaller ⊢
        omega

/-- Both digit strings can advance together only if neither one changes. -/
theorem wotsChecksumDominance (w len1 len2 : Nat) (hw : 2 ≤ w) (m1 m2 c1 c2 : List Nat)
    (hm1 : m1.length = len1) (hm2 : m2.length = len1)
    (hc1 : c1.length = len2) (hc2 : c2.length = len2)
    (dm1 : ∀ d ∈ m1, d < w) (dm2 : ∀ d ∈ m2, d < w)
    (dc1 : ∀ d ∈ c1, d < w) (dc2 : ∀ d ∈ c2, d < w)
    (enc1 : baseWValue w c1 = wotsChecksum w m1) (enc2 : baseWValue w c2 = wotsChecksum w m2)
    (messages : digitsLE m1 m2) (checksums : digitsLE c1 c2) :
    m1 = m2 ∧ c1 = c2 := by
  have msg := wotsDigitOrder w hw m1 m2 (hm1.trans hm2.symm) dm1 dm2 messages
  have chk := wotsDigitOrder w hw c1 c2 (hc1.trans hc2.symm) dc1 dc2 checksums
  rcases msg with rfl | ⟨_, decrease⟩ <;> rcases chk with rfl | ⟨increase, _⟩
  · exact ⟨rfl, rfl⟩
  all_goals omega

theorem wotsChecksumFitsFips205 : 15 * 32 < 16 ^ 3 := by decide
theorem wotsChecksumFitsOracle48 : 15 * 12 < 16 ^ 2 := by decide
theorem wotsChecksumFitsOracle64 : 15 * 16 < 16 ^ 2 := by decide

/-- The two checksum digits are the quotient and remainder of division by w. -/
theorem wotsOracleStepLaw (w c : Nat) (hw : 2 ≤ w) (bound : c < w * w) :
    c + ((w - 1) - c / w) + ((w - 1) - c % w) = 2 * (w - 1) + (w - 1) * (c / w) := by
  have pos : 0 < w := by omega
  have high := (Nat.div_lt_iff_lt_mul pos).mpr bound
  have low := Nat.mod_lt c pos
  have split := Nat.div_add_mod c w
  have enough := Nat.mul_le_mul_right (c / w) (show 1 ≤ w by omega)
  rw [Nat.sub_mul, Nat.one_mul]
  omega

theorem wotsOracleStepsDivisible (w c : Nat) (hw : 2 ≤ w) (bound : c < w * w) :
    (w - 1) ∣ c + ((w - 1) - c / w) + ((w - 1) - c % w) := by
  rw [wotsOracleStepLaw w c hw bound]
  exact ⟨2 + c / w, by rw [Nat.mul_add, Nat.mul_comm (w - 1) 2]⟩

def slhTotalSteps (c : Nat) : Nat :=
  c + (15 - c / 256) + (15 - (c / 16) % 16) + (15 - c % 16)

theorem slhTotalStepsAligned (c : Nat) (h : c ≤ 480) :
    slhTotalSteps c = c + checksum (alignedSuffix c) := by
  simp only [slhTotalSteps, alignedSuffix, checksum, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil]
  omega

theorem slhWotsStepLaw (c : Nat) (bound : c ≤ 480) :
    slhTotalSteps c = 45 + 15 * (c / 16 + c / 256) := by
  unfold slhTotalSteps
  omega

theorem slhWotsStepsDivisible (c : Nat) (bound : c ≤ 480) : slhTotalSteps c % 15 = 0 := by
  rw [slhWotsStepLaw c bound]
  omega

theorem slhWotsStepBounds (c : Nat) (bound : c ≤ 480) :
    45 ≤ slhTotalSteps c ∧ slhTotalSteps c ≤ 510 := by
  rw [slhWotsStepLaw c bound]
  omega

/-- At c = 256 both quotients increase, skipping k = 16. -/
theorem slhWotsGap285 (c : Nat) (bound : c ≤ 480) : slhTotalSteps c ≠ 285 := by
  rw [slhWotsStepLaw c bound]
  omega

theorem slhWotsGap285Unique (k : Nat) (bound : k ≤ 31) (other : 45 + 15 * k ≠ 285) :
    ∃ c ≤ 480, slhTotalSteps c = 45 + 15 * k := by
  by_cases low : k < 16
  · refine ⟨16 * k, by omega, ?_⟩
    rw [slhWotsStepLaw _ (by omega)]
    omega
  · refine ⟨16 * (k - 1), by omega, ?_⟩
    rw [slhWotsStepLaw _ (by omega)]
    omega

theorem domainTagInjective (t1 t2 : UInt8) (p1 p2 : List UInt8) (distinct : t1 ≠ t2) :
    t1 :: p1 ≠ t2 :: p2 :=
  fun eq => distinct (List.cons.inj eq).1

/-- Separation of the tagged inputs before hashing. -/
theorem p2mrDomainTags :
    ([0x00, 0x01, 0x02, 0x03] : List UInt8).Pairwise
      (fun a b => ∀ p q : List UInt8, a :: p ≠ b :: q) := by
  apply List.Pairwise.imp (R := (· ≠ ·)) (fun h p q => domainTagInjective _ _ p q h)
  decide

theorem storageRentLeaderGuard (creationHeight height : Nat) (_created : creationHeight ≤ height)
    (young : height - creationHeight < 1051200) : ¬ (1051200 ≤ height - creationHeight) :=
  Nat.not_le_of_lt young

section

-- Scala promotes a signed Byte to a 32-bit Int before applying the mask.
-- Lean 4.24 has no bitwise AND on unbounded Int. Keep the JVM operation local.
local instance scalaIntAnd : AndOp Int where
  and x y := (BitVec.ofInt 32 x &&& BitVec.ofInt 32 y).toInt

theorem variantCByteMaskExact (b : BitVec 8) :
    ((b.toInt &&& (255 : Int)) : Int) = Int.ofNat b.toNat := by
  change (BitVec.ofInt 32 b.toInt &&& BitVec.ofInt 32 255).toInt = _
  have bound := b.isLt
  have masked : (BitVec.ofInt 32 b.toInt &&& BitVec.ofInt 32 255).toNat = b.toNat := by
    rw [BitVec.toNat_and]
    change (BitVec.ofInt 32 b.toInt).toNat &&& (2 ^ 8 - 1) = b.toNat
    rw [Nat.and_two_pow_sub_one_eq_mod, BitVec.toNat_ofInt, BitVec.toInt_eq_toNat_cond]
    split <;> omega
  rw [BitVec.toInt_eq_toNat_of_lt (by omega), masked, Int.ofNat_eq_coe]

end

theorem variantCByteStepDivRem (u : Nat) (bound : u < 256) :
    u / 16 < 16 ∧ u % 16 < 16 ∧ 16 * (u / 16) + u % 16 = u := by
  omega

/-- Option C3 arithmetic for a full cycle of three leases, cooldown and one grid interval. -/
theorem p6OptionC3DutyCycle :
    let G : Nat := 1024
    let K := 128
    let L := 10 * G
    let B := 3
    let C := 30 * G
    let cycle := B * L + C + G
    let armed := B * L - K
    cycle = 62464 ∧ armed = 30592 ∧
      10000 * armed < 4898 * cycle ∧ 4897 * cycle < 10000 * armed ∧
      2 * armed < cycle := by
  decide

end Slh
