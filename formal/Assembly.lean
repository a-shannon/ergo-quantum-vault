import CoreGen

namespace Slh

def HashWidth (hash : Hash) : Prop := ∀ input, (hash input).length = 32

def pieceAt (signature : Bytes) (piece : Piece) := (signature.drop (16 * piece.slot)).take 16

theorem pieceExact (signature : Bytes) (size : signature.length = 7856) (piece : Piece) :
    Gen.pieceBytes signature piece = some (pieceAt signature piece) ∧ (pieceAt signature piece).length = 16 := by
  obtain ⟨bounds, limit⟩ := boundsExact piece
  constructor
  · have width (value : Nat) : (Int.ofNat (value + 16) - Int.ofNat value).toNat = 16 := by
      change ((↑(value + 16) : Int) - ↑value).toNat = 16
      omega
    simp only [Gen.pieceBytes, bounds, pieceAt, bind, Option.bind, width]
    rfl
  · simp only [pieceAt, List.length_take, List.length_drop, size]; omega

def assemble {count : Nat} (part : Fin count → Bytes) := ((List.finRange count).map part).flatten

theorem collectExact {count : Nat} (actual : Fin count → Option Bytes) (part : Fin count → Bytes)
    (exactPart : ∀ position, actual position = some (part position) ∧ (part position).length = 16) :
    Gen.collect actual = some (assemble part) ∧ (assemble part).length = count * 16 := by
  have loop (positions : List (Fin count)) (acc : Bytes) :
      positions.foldlM (fun previous index => do return previous ++ (← actual index)) acc =
        some (acc ++ (positions.map part).flatten) ∧ (positions.map part).flatten.length = positions.length * 16 := by
    induction positions generalizing acc with
    | nil => simp
    | cons index rest previous =>
      have step := previous (acc ++ part index)
      simp only [List.foldlM_cons, (exactPart index).1, List.map_cons, List.flatten_cons, List.length_append,
        (exactPart index).2, step.2, List.length_cons]
      exact ⟨by simpa only [List.append_assoc] using step.1, by omega⟩
  simpa only [Gen.collect, assemble, List.nil_append, List.length_finRange] using loop (List.finRange count) []

def nodeAddress (layer tree kind pair height index : Nat) : Bytes :=
  let full := toByte 4 layer ++ toByte 12 tree ++ toByte 4 kind ++ toByte 4 pair ++ toByte 4 height ++ toByte 4 index
  (full.drop 3).take 1 ++ (full.drop 8).take 8 ++ full.drop 19

theorem nodeAddressExact (layer tree kind pair height index : Nat) :
    nodeAddress layer tree kind pair height index = [BitVec.ofNat 8 layer] ++ wordBytes 8 tree ++
      [BitVec.ofNat 8 kind] ++ wordBytes 4 pair ++ wordBytes 4 height ++ wordBytes 4 index := by
  simp only [nodeAddress, toByte, Nat.div_div_eq_div_mul, wordBytes, Nat.shiftRight_eq_div_pow,
    List.cons_append, List.nil_append, List.drop_succ_cons, List.drop_zero, List.take_succ_cons,
    List.take_zero, Nat.mul_zero, Nat.pow_zero, Nat.div_one]

def nodeInput (key : Bytes) (layer tree kind pair height index : Nat) (payload : Bytes) :=
  key.take 16 ++ List.replicate 48 0#8 ++ nodeAddress layer tree kind pair height index ++ payload

def nodeSpec (hash : Hash) (key : Bytes) (layer tree kind pair height index : Nat) (payload : Bytes) :=
  (hash (nodeInput key layer tree kind pair height index payload)).take 16

theorem nodeWidth (hash : Hash) (width : HashWidth hash) (key : Bytes)
    (layer tree kind pair height index : Nat) (payload : Bytes) :
    (nodeSpec hash key layer tree kind pair height index payload).length = 16 := by
  rw [nodeSpec, List.length_take, width]; rfl

theorem nodeInputLength (key : Bytes) (size : key.length = 32) (layer tree kind pair height index : Nat)
    (payload : Bytes) : (nodeInput key layer tree kind pair height index payload).length = 86 + payload.length := by
  have address : (nodeAddress layer tree kind pair height index).length = 22 := by rw [nodeAddressExact]; rfl
  simp only [nodeInput, List.length_append, List.length_take, List.length_replicate, address, size]
  rfl

theorem nodeHashExact (hash : Hash) (key : Bytes) (layer : Nat) (tree : W64) (kind pair height index : Nat)
    (payload : Bytes) (pairBound : pair < 512) (heightBound : height ≤ 12) (indexBound : index < 57344) :
    Gen.nodeHash hash key (BitVec.ofNat 8 layer) tree (BitVec.ofNat 8 kind) (Int.ofNat pair) (Int.ofNat height)
      (Int.ofNat index) payload = nodeSpec hash key layer tree.toNat kind pair height index payload := by
  simp only [Gen.nodeHash, nodeSpec, nodeInput, nodeAddressExact, longBytes, intBytesExact pair (by omega),
    intBytesExact height (by omega), intBytesExact index (by omega), List.append_assoc]

def chainDigits (message : Bytes) := messageDigits message ++ alignedSuffix (checksum (messageDigits message))

def endpointSpec (hash : Hash) (key signature message : Bytes) (layer : Fin 7) (tree pair : Nat) (chain : Fin 35) :=
  let digit := (chainDigits message)[chain.val]?.getD 0
  let start := pieceAt signature (.wotsPart layer chain)
  (List.range' digit (15 - digit)).foldl (fun node step =>
    nodeSpec hash key layer.val tree 0 pair chain.val step node) start

theorem endpointExact (hash : Hash) (width : HashWidth hash) (key signature message : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) (messageSize : message.length = 16)
    (state : W64) (valid : state.msb = false) (layer : Fin 7) (chain : Fin 35) :
    let result := endpointSpec hash key signature message layer (state.toNat / 512) (state.toNat % 512) chain
    Gen.endpoint hash key signature state layer (wotsOutput message) chain = some result ∧ result.length = 16 := by
  obtain ⟨output, _, length, bounded⟩ := wotsExact message messageSize
  have fits : chain.val < (chainDigits message).length := by rw [chainDigits, length]; exact chain.isLt
  have small : (chainDigits message)[chain.val] < 16 := bounded _ (List.getElem_mem fits)
  have piece := pieceExact signature size (.wotsPart layer chain)
  have result := runChainExact hash key _ state layer.val chain.val _ (fun input _ => width input)
    keySize piece.2 valid layer.isLt chain.isLt small
  dsimp only [endpointSpec, Gen.endpoint]
  change wotsOutput message = (_ :: chainDigits message).map encoded at output
  rw [output, List.map_cons, List.getElem?_cons_succ, List.getElem?_map, List.getElem?_eq_getElem fits, piece.1]
  exact result

def wotsPartsSpec (hash : Hash) (key signature message : Bytes) (layer : Fin 7) (tree pair : Nat) :=
  assemble (endpointSpec hash key signature message layer tree pair)

def wotsKeySpec (hash : Hash) (key signature message : Bytes) (layer : Fin 7) (tree pair : Nat) :=
  nodeSpec hash key layer.val tree 1 pair 0 0 (wotsPartsSpec hash key signature message layer tree pair)

theorem wotsKeyExact (hash : Hash) (width : HashWidth hash) (key signature message : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) (messageSize : message.length = 16)
    (state : W64) (valid : state.msb = false) (layer : Fin 7) :
    let tree := state.toNat / 512
    let pair := state.toNat % 512
    let parts := wotsPartsSpec hash key signature message layer tree pair
    let result := wotsKeySpec hash key signature message layer tree pair
    Gen.wotsKey hash key signature message state layer = some result ∧ parts.length = 560 ∧
      (nodeInput key layer.val tree 1 pair 0 0 parts).length = 646 ∧ result.length = 16 := by
  have all := collectExact _ _ (endpointExact hash width key signature message keySize size messageSize state valid layer)
  have split := splitExact state valid
  dsimp only [wotsKeySpec, wotsPartsSpec]
  refine ⟨?_, all.2, ?_, nodeWidth _ width ..⟩
  · have compressedKey := nodeHashExact hash key layer.val (Gen.parent state) 1 (state.toNat % 512) 0 0
      (wotsPartsSpec hash key signature message layer (state.toNat / 512) (state.toNat % 512))
      (by omega) (by decide) (by decide)
    simp only [Gen.wotsKey, layerByteExact _ layer.isLt, split.1, all.1, bind, Option.bind]
    rw [split.2.1] at compressedKey
    exact congrArg some compressedKey
  · rw [nodeInputLength key keySize, all.2]

end Slh
