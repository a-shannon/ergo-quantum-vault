import Gen

namespace Slh

theorem checkedOfBounds (value : Int) (lower : -2147483648 ≤ value) (upper : value < 2147483648) :
    checkedInt value = some value := by simp [checkedInt, lower, upper]

theorem addSafe (left right : Int) (lower : -2147483648 ≤ left + right) (upper : left + right < 2147483648) :
    checkedAdd (some left) (some right) = some (left + right) := checkedOfBounds _ lower upper

theorem mulSafe (left right : Int) (lower : -2147483648 ≤ left * right) (upper : left * right < 2147483648) :
    checkedMul (some left) (some right) = some (left * right) := checkedOfBounds _ lower upper

theorem divSafe (left right : Int) (pos : 0 ≤ left) (nonzero : right ≠ 0)
    (lower : -2147483648 ≤ left / right) (upper : left / right < 2147483648) :
    checkedDiv (some left) (some right) = some (left / right) := by
  change (if right = 0 then none else checkedInt (left.tdiv right)) = _
  rw [if_neg nonzero, Int.tdiv_eq_ediv, if_pos (Or.inl pos), Int.add_zero]
  exact checkedOfBounds _ lower upper

theorem remSafe (left right : Int) (pos : 0 ≤ left) (nonzero : right ≠ 0)
    (lower : -2147483648 ≤ left % right) (upper : left % right < 2147483648) :
    checkedRem (some left) (some right) = some (left % right) := by
  change (if right = 0 then none else checkedInt (left.tmod right)) = _
  rw [if_neg nonzero, Int.tmod_eq_emod, if_pos (Or.inl pos)]
  simpa using checkedOfBounds _ lower upper

theorem rejectedOperations :
    checkedAdd (some 2147483647) (some 1) = none ∧
    checkedSub (some (-2147483648)) (some 1) = none ∧
    checkedSub (some 2147483647) (some (-1)) = none ∧
    checkedMul (some 1073741824) (some 2) = none ∧
    checkedDiv (some (-2147483648)) (some (-1)) = none ∧
    checkedDiv (some 1) (some 0) = none ∧ checkedRem (some 1) (some 0) = none ∧
    narrowLong 4294967807#64 = none ∧ narrowLong (BitVec.ofInt 64 (-2147483649)) = none := by
  decide +kernel

set_option maxHeartbeats 800000 in
theorem byteExact (raw : W8) :
    selectLT (widenByte raw) (some 0) (checkedAdd (widenByte raw) (some 256)) (widenByte raw) =
    some (Int.ofNat raw.toNat) := by
  revert raw
  decide +kernel

theorem appendByte {width : Nat} (front : BitVec width) (last : W8) :
    (front ++ last).toNat = front.toNat * 256 + last.toNat := by
  rw [BitVec.toNat_append, ← Nat.shiftLeft_add_eq_or_of_lt last.isLt, Nat.shiftLeft_eq]

def treeWord (digest : Digest) : Nat :=
  ((((((digest 21).toNat * 256 + (digest 22).toNat) * 256 + (digest 23).toNat) * 256 +
    (digest 24).toNat) * 256 + (digest 25).toNat) * 256 + (digest 26).toNat) * 256 + (digest 27).toNat

theorem treeExact (digest : Digest) : (Gen.tree digest).toNat = treeWord digest % 2^54 := by
  unfold Gen.tree treeWord
  rw [BitVec.toNat_and, show (18014398509481983#64).toNat = 2^54 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod]
  rw [appendByte, appendByte, appendByte, appendByte, appendByte, appendByte, appendByte]
  simp

def leafValue (digest : Digest) : Nat := ((digest 28).toNat * 256 + (digest 29).toNat) % 512

theorem leafExact (digest : Digest) : Gen.leaf digest = some (Int.ofNat (leafValue digest)) := by
  have high := (digest 28).isLt
  have low := (digest 29).isLt
  simp (disch := omega) [Gen.leaf, byteExact, leafValue, remSafe, mulSafe, addSafe]
  omega

theorem packedExact (treeId : W64) (leafId : W32) (treeBound : treeId.toNat < 2^54)
    (leafBound : leafId.toNat < 512) : (Gen.pack treeId leafId).toNat = treeId.toNat * 512 + leafId.toNat ∧
    (Gen.pack treeId leafId).msb = false := by
  have pos : leafId.msb = false := by rw [BitVec.msb_eq_false_iff_two_mul_lt]; omega
  have numeric : (Gen.pack treeId leafId).toNat = treeId.toNat * 512 + leafId.toNat := by
    rw [Gen.pack, widenInt, BitVec.toNat_or, BitVec.toNat_shiftLeft,
      BitVec.signExtend_eq_setWidth_of_msb_false pos, BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (show treeId.toNat <<< 9 < 2^64 by rw [Nat.shiftLeft_eq]; omega),
      Nat.mod_eq_of_lt (show leafId.toNat < 2^64 by omega),
      ← Nat.shiftLeft_add_eq_or_of_lt (show leafId.toNat < 2^9 by omega), Nat.shiftLeft_eq]
  exact ⟨numeric, by rw [BitVec.msb_eq_false_iff_two_mul_lt, numeric]; omega⟩

theorem splitExact (state : W64) (valid : state.msb = false) :
    Gen.child state = some (Int.ofNat (state.toNat % 512)) ∧
    (Gen.parent state).toNat = state.toNat / 512 ∧ (Gen.parent state).msb = false := by
  have bound := state.isLt
  have reduced : (state &&& 511#64).toNat = state.toNat % 512 := by
    rw [BitVec.toNat_and, show (511#64).toNat = 2^9 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod]
  have pos : (state &&& 511#64).msb = false := by
    rw [BitVec.msb_eq_false_iff_two_mul_lt, reduced]; omega
  simp only [Gen.child, narrowLong, BitVec.toInt_eq_toNat_of_msb pos, reduced, Gen.parent,
    BitVec.msb_eq_false_iff_two_mul_lt, BitVec.toNat_sshiftRight_of_msb_false valid, Nat.shiftRight_eq_div_pow]
  refine ⟨checkedOfBounds _ (by omega) (by omega), trivial, ?_⟩
  omega

def ascend (state : W64) : Nat → W64
  | 0 => state
  | steps + 1 => Gen.parent (ascend state steps)

theorem ascendExact (state : W64) (valid : state.msb = false) (steps : Nat) :
    (ascend state steps).toNat = state.toNat / 512^steps ∧ (ascend state steps).msb = false := by
  induction steps with
  | zero => simp [ascend, valid]
  | succ steps prev =>
    have step := splitExact (ascend state steps) prev.2
    exact ⟨by rw [ascend, step.2.1, prev.1, Nat.div_div_eq_div_mul, Nat.pow_succ], step.2.2⟩

def initial (digest : Digest) : W64 := Gen.pack (Gen.tree digest) (BitVec.ofNat 32 (leafValue digest))

theorem initialExact (digest : Digest) :
    (Gen.leaf digest).map (fun value => Gen.pack (Gen.tree digest) (BitVec.ofInt 32 value)) = some (initial digest) ∧
    (initial digest).toNat = treeWord digest % 2^54 * 512 + leafValue digest ∧
    (initial digest).msb = false := by
  have leafBound : leafValue digest < 512 := Nat.mod_lt _ (by decide)
  have cast : (BitVec.ofNat 32 (leafValue digest)).toNat = leafValue digest := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
  have packed := packedExact (Gen.tree digest) (BitVec.ofNat 32 (leafValue digest))
    (by rw [treeExact]; exact Nat.mod_lt _ (by decide)) (by rw [cast]; exact leafBound)
  refine ⟨?_, ?_, packed.2⟩
  · simp [leafExact, initial]
  · rw [initial, packed.1, cast, treeExact]

theorem pathEnds (digest : Digest) : ascend (initial digest) 7 = 0#64 := by
  have pos := (initialExact digest).2.2
  apply BitVec.eq_of_toNat_eq
  rw [(ascendExact _ pos 7).1, Nat.div_eq_of_lt (show _ < 512^7 from BitVec.toNat_lt_of_msb_false pos)]
  rfl

def layerIndices (digest : Digest) : Nat → Nat × Nat
  | 0 => (leafValue digest, treeWord digest % 2^54)
  | layer + 1 =>
    let previousTree := (layerIndices digest layer).2
    (previousTree % 512, previousTree / 512)

theorem layerExact (digest : Digest) (layer : Nat) :
    let state := ascend (initial digest) layer
    Gen.child state = some (Int.ofNat (layerIndices digest layer).1) ∧
    (Gen.parent state).toNat = (layerIndices digest layer).2 := by
  have step := splitExact _ (ascendExact _ (initialExact digest).2.2 layer).2
  dsimp only
  rw [step.1, step.2.1]
  clear step
  induction layer with
  | zero =>
    have leafBound : leafValue digest < 512 := Nat.mod_lt _ (by decide)
    simp only [ascend, layerIndices, (initialExact digest).2.1]
    refine ⟨congrArg (fun value => some (Int.ofNat value)) ?_, ?_⟩ <;> omega
  | succ layer previous =>
    have next := (splitExact _ (ascendExact _ (initialExact digest).2.2 layer).2).2.1
    rw [ascend, next, previous.2, layerIndices]
    exact ⟨rfl, rfl⟩

theorem windowExact (lane : W32) (valid : lane.toNat < 14) :
    Gen.offset lane = some (Int.ofNat (lane.toNat / 2 * 3)) ∧ lane.toNat / 2 * 3 + 2 < 21 := by
  have pos : lane.msb = false := by rw [BitVec.msb_eq_false_iff_two_mul_lt]; omega
  simp (disch := omega) [Gen.offset, BitVec.toInt_eq_toNat_of_msb pos, divSafe, mulSafe]
  omega

def digit (lane : W32) (first middle last : W8) : Nat :=
  let word := first.toNat * 65536 + middle.toNat * 256 + last.toNat
  if lane.toNat % 2 = 0 then word / 4096 else word % 4096

theorem forsExact (lane : W32) (valid : lane.toNat < 14) (first middle last : W8) :
    Gen.forsBase lane first middle last = some (Int.ofNat (lane.toNat * 4096 + digit lane first middle last)) ∧
    digit lane first middle last < 4096 ∧ lane.toNat * 4096 + digit lane first middle last < 57344 := by
  have firstBound := first.isLt
  have middleBound := middle.isLt
  have lastBound := last.isLt
  have pos : lane.msb = false := by rw [BitVec.msb_eq_false_iff_two_mul_lt]; omega
  simp only [Gen.forsBase, byteExact, BitVec.toInt_eq_toNat_of_msb pos, digit]
  simp (disch := omega) [mulSafe, remSafe, divSafe, addSafe, selectEq]
  split <;> split <;> simp (disch := omega) [addSafe] <;> omega

def octet (digest : Digest) (index : Nat) : W8 :=
  if valid : index < 32 then digest ⟨index, valid⟩ else 0#8

def bigEndian (digest : Digest) : Nat → Nat
  | 0 => 0
  | count + 1 => bigEndian digest count * 256 + (octet digest count).toNat

theorem dropSuffix (digest : Digest) (count extra : Nat) :
    bigEndian digest (count + extra) / 2^(8 * extra) = bigEndian digest count := by
  induction extra with
  | zero => simp
  | succ extra previous =>
    have bound := (octet digest (count + extra)).isLt
    have drop : bigEndian digest (count + extra + 1) / 2^8 = bigEndian digest (count + extra) := by
      rw [bigEndian]; omega
    rw [← Nat.add_assoc, Nat.mul_succ, Nat.add_comm (8 * extra), Nat.pow_add, ← Nat.div_div_eq_div_mul, drop]
    exact previous

def base12 (digest : Digest) (lane : Nat) := (bigEndian digest 21 / 2^(12 * (13 - lane))) % 4096

theorem digitExact (digest : Digest) (lane : W32) (valid : lane.toNat < 14) :
    let offset := lane.toNat / 2 * 3
    digit lane (octet digest offset) (octet digest (offset + 1)) (octet digest (offset + 2)) =
      base12 digest lane.toNat := by
  let offset := lane.toNat / 2 * 3
  have range : offset + 3 ≤ 21 := by unfold offset; omega
  have shift : 12 * (13 - lane.toNat) = 8 * (21 - (offset + 3)) +
      (if lane.toNat % 2 = 0 then 12 else 0) := by unfold offset; split <;> omega
  have top := dropSuffix digest (offset + 3) (21 - (offset + 3))
  rw [Nat.add_sub_of_le range] at top
  have first := (octet digest offset).isLt
  have middle := (octet digest (offset + 1)).isLt
  have last := (octet digest (offset + 2)).isLt
  dsimp only [digit, base12]
  rw [shift, Nat.pow_add, ← Nat.div_div_eq_div_mul, top, bigEndian, bigEndian, bigEndian]
  unfold offset at *
  split <;> omega

def indexedBase (digest : Digest) (lane : W32) : SInt := do
  let raw ← Gen.offset lane
  let offset := raw.toNat
  if raw < 0 ∨ offset + 2 ≥ 21 then none else
    Gen.forsBase lane (octet digest offset) (octet digest (offset + 1)) (octet digest (offset + 2))

theorem indexedBaseExact (digest : Digest) (lane : W32) (valid : lane.toNat < 14) :
    indexedBase digest lane = some (Int.ofNat (lane.toNat * 4096 + base12 digest lane.toNat)) := by
  have window := windowExact lane valid
  simp only [indexedBase, window.1, bind, Option.bind, Int.toNat]
  have pos : 0 ≤ Int.ofNat (lane.toNat / 2 * 3) := Int.natCast_nonneg _
  rw [if_neg (by omega)]
  rw [(forsExact lane valid _ _ _).1, digitExact digest lane valid]

end Slh
