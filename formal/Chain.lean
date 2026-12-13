import Wots

namespace Slh

theorem stepsExact (digit : Nat) (valid : digit < 16) :
    Gen.chainSteps digit = List.range' digit (15 - digit) := by
  have all : ∀ start : Fin 16, Gen.chainSteps start.val = List.range' start.val (15 - start.val) := by
    decide +kernel
  exact all ⟨digit, valid⟩

theorem stepBounds (digit : Nat) (valid : digit < 16) :
    (Gen.chainSteps digit).length = 15 - digit ∧
    ∀ step ∈ Gen.chainSteps digit, digit ≤ step ∧ step < 15 := by
  rw [stepsExact digit valid]
  refine ⟨List.length_range', ?_⟩
  intro step member
  obtain ⟨offset, bound, position⟩ := List.mem_range'.mp member
  rw [Nat.one_mul] at position
  omega

theorem wotsSchedules (node : List W8) (size : node.length = 16) (chain : Fin 35) :
    ∃ digit, (wotsOutput node)[chain.val + 1]? = some (encoded digit) ∧ digit < 16 ∧
      Gen.chainSteps digit = List.range' digit (15 - digit) := by
  let digits := messageDigits node ++ alignedSuffix (checksum (messageDigits node))
  obtain ⟨output, _, length, bounded⟩ := wotsExact node size
  have fits : chain.val < digits.length := by rw [show digits.length = 35 from length]; exact chain.isLt
  have valid := bounded _ (List.getElem_mem fits)
  refine ⟨digits[chain.val], ?_, valid, stepsExact _ valid⟩
  rw [output, List.map_cons, List.getElem?_cons_succ, List.getElem?_map, List.getElem?_eq_getElem fits]
  rfl

def toByte : Nat → Nat → List W8
  | 0, _ => []
  | width + 1, value => toByte width (value / 256) ++ [BitVec.ofNat 8 value]

def compressed (layer tree leaf chain step : Nat) : List W8 :=
  let full := toByte 4 layer ++ toByte 12 tree ++ toByte 4 0 ++ toByte 4 leaf ++ toByte 4 chain ++ toByte 4 step
  (full.drop 3).take 1 ++ (full.drop 8).take 8 ++ full.drop 19

theorem compressionExact (layer tree leaf chain step : Nat) :
    compressed layer tree leaf chain step = [BitVec.ofNat 8 layer] ++ wordBytes 8 tree ++
      [0#8] ++ wordBytes 4 leaf ++ wordBytes 4 chain ++ wordBytes 4 step := by
  simp only [compressed, toByte, Nat.div_div_eq_div_mul, wordBytes, Nat.shiftRight_eq_div_pow,
    List.cons_append, List.nil_append, List.drop_succ_cons, List.drop_zero, List.take_succ_cons,
    List.take_zero, Nat.mul_zero, Nat.pow_zero, Nat.div_one]

theorem intBytesExact (value : Nat) (small : value < 2147483648) :
    intBytes (Int.ofNat value) = wordBytes 4 value := by
  change wordBytes 4 (BitVec.ofInt 32 (↑value : Int)).toNat = _
  rw [BitVec.toNat_ofInt, Int.emod_eq_of_lt (by omega) (by omega)]
  rfl

theorem layerByteExact (layer : Nat) (valid : layer < 7) :
    signedByte (Int.ofNat layer) = some (BitVec.ofNat 8 layer) := by
  have all : ∀ index : Fin 7, signedByte (Int.ofNat index.val) = some (BitVec.ofNat 8 index.val) := by
    decide +kernel
  exact all ⟨layer, valid⟩

def adr (state : W64) (layer chain step : Nat) :=
  compressed layer (state.toNat / 512) (state.toNat % 512) chain step

theorem addressExact (state : W64) (layer chain step : Nat) (valid : state.msb = false)
    (depth : layer < 7) (index : chain < 35) (bound : step < 15) :
    Gen.chainAddress state layer chain step = some (adr state layer chain step) ∧
      (adr state layer chain step).length = 22 ∧ state.toNat / 512 < 2^54 := by
  have split := splitExact state valid
  have limit := BitVec.toNat_lt_of_msb_false valid
  refine ⟨?_, ?_, by omega⟩
  · simp only [Gen.chainAddress, layerByteExact layer depth, split.1, bind, Option.bind,
      longBytes, split.2.1, intBytesExact (state.toNat % 512) (by omega), intBytesExact chain (by omega),
      intBytesExact step (by omega), adr, compressionExact]
    rfl
  · rw [adr, compressionExact]; rfl

theorem layerAddressExact (digest : Digest) (layer : Fin 7) (chain : Fin 35) (step : Fin 15) :
    let indices := layerIndices digest layer.val
    Gen.chainAddress (ascend (initial digest) layer.val) layer.val chain.val step.val =
      some (compressed layer.val indices.2 indices.1 chain.val step.val) := by
  have valid := (ascendExact _ (initialExact digest).2.2 layer.val).2
  have split := splitExact _ valid
  have indices := layerExact digest layer.val
  dsimp only at indices ⊢
  rw [(addressExact _ _ _ _ valid layer.isLt chain.isLt step.isLt).1, adr, ← split.2.1, indices.2]
  have leaf := Option.some.inj (split.1.symm.trans indices.1)
  rw [Int.ofNat_inj.mp leaf]

def fInput (key node : List W8) (state : W64) (layer chain step : Nat) :=
  key.take 16 ++ List.replicate 48 0#8 ++ adr state layer chain step ++ node

theorem inputExact (key node : List W8) (state : W64) (layer chain step : Nat)
    (keySize : key.length = 32) (nodeSize : node.length = 16) (valid : state.msb = false)
    (depth : layer < 7) (index : chain < 35) (bound : step < 15) :
    Gen.chainInput key node state layer chain step = some (fInput key node state layer chain step) ∧
      (fInput key node state layer chain step).length = 102 := by
  have address := addressExact _ _ _ _ valid depth index bound
  constructor
  · rw [Gen.chainInput, address.1]; rfl
  · simp [fInput, address.2.1, keySize, nodeSize]

def chainSpec (hash : List W8 → List W8) (key : List W8) (state : W64) (layer chain : Nat)
    (start : List W8) (steps : List Nat) :=
  steps.foldl (fun node step => (hash (fInput key node state layer chain step)).take 16) start

theorem runChainExact (hash : List W8 → List W8) (key start : List W8) (state : W64) (layer chain digit : Nat)
    (hashSize : ∀ input, input.length = 102 → (hash input).length = 32)
    (keySize : key.length = 32) (startSize : start.length = 16) (valid : state.msb = false)
    (depth : layer < 7) (index : chain < 35) (small : digit < 16) :
    let result := chainSpec hash key state layer chain start (List.range' digit (15 - digit))
    Gen.runChain hash key start state layer chain digit = some result ∧ result.length = 16 := by
  dsimp only [Gen.runChain, chainSpec]
  rw [← stepsExact digit small]
  have bounds := (stepBounds digit small).2
  generalize Gen.chainSteps digit = steps at bounds ⊢
  induction steps generalizing start with
  | nil => exact ⟨rfl, startSize⟩
  | cons step rest previous =>
    have input := inputExact key start state layer chain step keySize startSize valid depth index
      (bounds step List.mem_cons_self).2
    have next : ((hash (fInput key start state layer chain step)).take 16).length = 16 := by
      rw [List.length_take, hashSize _ input.2]; rfl
    rw [List.foldlM_cons, List.foldl_cons, input.1]
    exact previous _ next (fun value member => bounds value (List.mem_cons_of_mem _ member))

end Slh
